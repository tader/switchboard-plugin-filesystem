#ifndef SWITCHBOARD_LINUX_PUBLICATION_H
#define SWITCHBOARD_LINUX_PUBLICATION_H

#include "publication_evidence.h"
#include <linux/fs.h>

namespace linux_folder {

enum class PublicationOutcome { accepted, conflict, unavailable, uncertain };
enum class RecoveryOutcome { completed, fenced, unresolved };
struct DestinationExists {};

// The initial Linux publication slice supports exclusive create of a direct
// child. No replacement or upload operation can reach this rename.
class InlinePublication {
    struct PreparedCreate {
        Binding root;
        std::string target;
        std::string file;
    };

    FolderHost& host_;
    std::optional<Binding> staging_;
    std::unordered_map<std::string, PreparedCreate> prepared_;

    static void validate_id(const std::string& id) {
        if (id.size() != 64 || id.find_first_not_of("0123456789abcdef") != std::string::npos) unavailable();
    }

    static void validate_name(const std::string& name) {
        validate_component(name);
        if (name.size() > 255 || reserved(name) || name.find_first_of("\\:") != std::string::npos ||
            std::ranges::any_of(name, [](unsigned char ch) { return ch < 0x20; })) unavailable();
    }

    OpenFolder staging() const {
        if (!staging_) unavailable();
        auto directory = host_.publication_staging(staging_->path);
        if (directory.binding.chain != staging_->chain) unavailable();
        directory.descriptor = open_directory(directory.descriptor);
        require_no_acl(directory.descriptor, true);
        return directory;
    }

    OpenFolder destination(const Binding& binding, const std::string& name, std::uint64_t mount) const {
        validate_name(name);
        auto folder = host_.publication_root(binding);
        folder.descriptor = open_directory(folder.descriptor);
        if (inspect(folder.descriptor).unique_mount != mount) unavailable();
        require_no_acl(folder.descriptor, true);
        return folder;
    }

    static long rename_exclusive(const Descriptor& from, const std::string& source,
                                 const Descriptor& to, const std::string& target) {
        return ::syscall(SYS_renameat2, from.get(), source.c_str(), to.get(), target.c_str(), RENAME_NOREPLACE);
    }

    static void persist_terminal(const Descriptor& directory, const std::string& name, const std::string& file) {
        const auto temporary = "marker-" + token();
        persist_evidence(directory, temporary, file);
        if (rename_exclusive(directory, temporary, directory, name) < 0) {
            const int error = errno;
            ::unlinkat(directory.get(), temporary.c_str(), 0);
            if (error != EEXIST) unavailable();
            const auto existing = read_evidence(directory, name);
            if (!existing || *existing != file) unavailable();
        }
        sync_directory(directory);
    }

    static gid_t creation_group(const Descriptor& parent) {
        struct stat status {};
        if (::fstat(parent.get(), &status) < 0) unavailable();
        return (status.st_mode & S_ISGID) ? status.st_gid : ::getegid();
    }

    static mode_t creation_mode() {
        // Do not change the process-global umask from a Node worker thread.
        std::ifstream status("/proc/thread-self/status");
        std::string line;
        while (std::getline(status, line)) {
            if (!line.starts_with("Umask:")) continue;
            std::istringstream input(line.substr(6));
            std::string value;
            unsigned mask = 0;
            if (!(input >> value) || value.size() != 4) unavailable();
            const auto parsed = std::from_chars(value.data(), value.data() + value.size(), mask, 8);
            if (parsed.ec != std::errc() || parsed.ptr != value.data() + value.size() || mask > 0777) unavailable();
            return 0666 & ~mask;
        }
        unavailable();
    }

    static bool absent(const Descriptor& directory, const std::string& name) {
        struct stat entry {};
        return ::fstatat(directory.get(), name.c_str(), &entry, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
    }

    static void reclaim_fenced(const Descriptor& directory, const std::string& stage, const std::string& identity) {
        if (evidence_file(directory, stage)) {
            if (!linked_identity(directory, stage, identity)) unavailable();
            if (::unlinkat(directory.get(), stage.c_str(), 0) < 0 && errno != ENOENT) unavailable();
        }
        sync_directory(directory);
    }

    RecoveryOutcome reconcile(const std::string& id, const Binding& root, bool never_dispatched = false) const {
        validate_id(id);
        if (root.chain.empty()) return RecoveryOutcome::unresolved;
        auto work = staging();
        const auto& directory = work.descriptor;
        const auto record = read_evidence(directory, "evidence-" + id);
        if (!record) {
            if (!never_dispatched || root.publication_staging_identity != work.binding.chain.back())
                return RecoveryOutcome::unresolved;
            for (const auto* prefix : {"stage-", "fenced-", "completed-", "fence-confirmed-"}) {
                if (!absent(directory, prefix + id)) return RecoveryOutcome::unresolved;
            }
            sync_directory(directory);
            return RecoveryOutcome::fenced;
        }
        const auto proof = PublicationEvidence::decode(*record);
        if (proof.path.size() != 1 || proof.root != root.chain.back() ||
            proof.staging != work.binding.chain.back() || proof.parent != root.chain)
            return RecoveryOutcome::unresolved;

        if (const auto done = read_evidence(directory, "completed-" + id); done && *done == proof.staged_file) {
            sync_directory(directory);
            return RecoveryOutcome::completed;
        }
        const auto stage = "stage-" + id;
        const auto fenced = "fenced-" + id;
        const auto terminal = "fence-confirmed-" + id;
        if (const auto done = read_evidence(directory, terminal); done && *done == proof.staged_file) {
            if (!absent(directory, stage)) return RecoveryOutcome::unresolved;
            reclaim_fenced(directory, fenced, proof.staged_file);
            return RecoveryOutcome::fenced;
        }
        if (linked_identity(directory, stage, proof.staged_file))
            rename_exclusive(directory, stage, directory, fenced);
        if (linked_identity(directory, fenced, proof.staged_file)) {
            sync_directory(directory);
            persist_terminal(directory, terminal, proof.staged_file);
            if (!absent(directory, stage)) return RecoveryOutcome::unresolved;
            reclaim_fenced(directory, fenced, proof.staged_file);
            return RecoveryOutcome::fenced;
        }

        auto target = destination(root, proof.path.front(), inspect(directory).unique_mount);
        if (!linked_identity(target.descriptor, proof.path.front(), proof.staged_file)) return RecoveryOutcome::unresolved;
        sync_directory(target.descriptor);
        sync_directory(directory);
        try { persist_terminal(directory, "completed-" + id, proof.staged_file); } catch (...) {}
        return RecoveryOutcome::completed;
    }

public:
    InlinePublication(FolderHost& host, const std::optional<std::string>& staging_path) : host_(host) {
        if (staging_path) staging_ = host_.publication_staging(*staging_path).binding;
    }

    std::optional<std::string> staging_identity() const {
        if (!staging_) return {};
        return staging().binding.chain.back();
    }

    std::string prepare(const std::string& id, const Binding& root, const std::vector<std::string>& path, bool replace,
                        const unsigned char* content, size_t size) {
        validate_id(id);
        if (replace || path.size() != 1 || size > 524288 || prepared_.size() >= 32 || prepared_.contains(id)) unavailable();
        auto work = staging();
        const auto& directory = work.descriptor;
        if (root.publication_staging_identity && root.publication_staging_identity != work.binding.chain.back()) unavailable();
        if (read_evidence(directory, "evidence-" + id)) unavailable();
        auto target = destination(root, path.front(), inspect(directory).unique_mount);
        struct stat existing {};
        if (::fstatat(target.descriptor.get(), path.front().c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0)
            throw DestinationExists{};
        if (errno != ENOENT) unavailable();

        const auto stage = "stage-" + id;
        Descriptor file(::openat(directory.get(), stage.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (::fchmod(file.get(), 0600) < 0) unavailable();
        require_no_acl(file);
        const auto file_key = stable_identity(inspect(file));
        if (::fsync(file.get()) < 0 || !linked_identity(directory, stage, file_key)) unavailable();
        const PublicationEvidence evidence{work.binding.chain.back(), root.chain.back(), file_key, root.chain, path};
        // Journal the verified empty stage before writing any private payload.
        persist_evidence(directory, "evidence-" + id, evidence.encode());
        try {
            write_bytes(file.get(), content, size);
            if (::fsync(file.get()) < 0 || !linked_identity(directory, stage, file_key)) unavailable();
            prepared_.emplace(id, PreparedCreate{root, path.front(), file_key});
            return id;
        } catch (...) {
            try { reconcile(id, root); } catch (...) { /* Preserve evidence for a later verified cleanup. */ }
            throw;
        }
    }

    PublicationOutcome publish(const std::string& id) {
        auto prepared = prepared_.extract(id);
        if (prepared.empty()) return PublicationOutcome::unavailable;
        auto& current = prepared.mapped();
        const auto stage = "stage-" + id;
        bool attempted = false;
        try {
            auto work = staging();
            auto target = destination(current.root, current.target, inspect(work.descriptor).unique_mount);
            const auto group = creation_group(target.descriptor);
            auto payload = evidence_file(work.descriptor, stage);
            if (!payload || stable_identity(inspect(*payload)) != current.file ||
                ::fchown(payload->get(), -1, group) < 0 || ::fchmod(payload->get(), creation_mode()) < 0 ||
                ::fsync(payload->get()) < 0) unavailable();
            auto checked = destination(current.root, current.target, inspect(work.descriptor).unique_mount);
            if (creation_group(checked.descriptor) != group || !linked_identity(work.descriptor, stage, current.file))
                unavailable();
            attempted = true;
            if (rename_exclusive(work.descriptor, stage, checked.descriptor, current.target) < 0) {
                if (errno != EEXIST) return PublicationOutcome::uncertain;
                return reconcile(id, current.root) == RecoveryOutcome::fenced
                    ? PublicationOutcome::conflict : PublicationOutcome::uncertain;
            }
            sync_directory(checked.descriptor);
            sync_directory(work.descriptor);
            persist_terminal(work.descriptor, "completed-" + id, current.file);
            return PublicationOutcome::accepted;
        } catch (...) {
            if (attempted) return PublicationOutcome::uncertain;
            try { reconcile(id, current.root); } catch (...) {}
            return PublicationOutcome::unavailable;
        }
    }

    void discard(const std::string& id) {
        auto prepared = prepared_.extract(id);
        if (!prepared.empty() && reconcile(id, prepared.mapped().root) != RecoveryOutcome::fenced) unavailable();
    }

    RecoveryOutcome recover(const std::string& id, const Binding& root, bool never_dispatched = false) {
        if (prepared_.contains(id)) return RecoveryOutcome::unresolved;
        try { return reconcile(id, root, never_dispatched); }
        catch (...) { return RecoveryOutcome::unresolved; }
    }

    void close() {
        prepared_.clear();
        staging_.reset();
    }
};

} // namespace linux_folder
#endif

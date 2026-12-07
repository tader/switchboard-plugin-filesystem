#ifndef SWITCHBOARD_LINUX_PUBLICATION_H
#define SWITCHBOARD_LINUX_PUBLICATION_H

#include "publication_evidence.h"
#include <linux/fs.h>

namespace linux_folder {

enum class PublicationOutcome { accepted, conflict, unavailable, uncertain };
enum class RecoveryOutcome { completed, fenced, unresolved };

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

    RecoveryOutcome reconcile(const std::string& id, const Binding& root) const {
        validate_id(id);
        if (root.chain.empty()) return RecoveryOutcome::unresolved;
        auto work = staging();
        const auto& directory = work.descriptor;
        const auto record = read_evidence(directory, "evidence-" + id);
        if (!record) return RecoveryOutcome::unresolved;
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
        if (linked_identity(directory, stage, proof.staged_file))
            rename_exclusive(directory, stage, directory, fenced);
        if (linked_identity(directory, fenced, proof.staged_file)) {
            sync_directory(directory);
            return RecoveryOutcome::fenced;
        }

        auto target = destination(root, proof.path.front(), inspect(directory).unique_mount);
        if (!linked_identity(target.descriptor, proof.path.front(), proof.staged_file)) return RecoveryOutcome::unresolved;
        sync_directory(target.descriptor);
        sync_directory(directory);
        try { persist_evidence(directory, "completed-" + id, proof.staged_file); } catch (...) {}
        return RecoveryOutcome::completed;
    }

public:
    InlinePublication(FolderHost& host, const std::optional<std::string>& staging_path) : host_(host) {
        if (staging_path) staging_ = host_.publication_staging(*staging_path).binding;
    }

    std::string prepare(const std::string& id, const Binding& root, const std::vector<std::string>& path, bool replace,
                        const unsigned char* content, size_t size) {
        validate_id(id);
        if (replace || path.size() != 1 || size > 524288 || prepared_.size() >= 32 || prepared_.contains(id)) unavailable();
        auto work = staging();
        const auto& directory = work.descriptor;
        if (read_evidence(directory, "evidence-" + id)) unavailable();
        auto target = destination(root, path.front(), inspect(directory).unique_mount);
        struct stat existing {};
        if (::fstatat(target.descriptor.get(), path.front().c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0)
            throw std::system_error(EEXIST, std::generic_category());
        if (errno != ENOENT) unavailable();

        const auto stage = "stage-" + id;
        Descriptor file(::openat(directory.get(), stage.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (::fchmod(file.get(), 0600) < 0) unavailable();
        require_no_acl(file);
        write_bytes(file.get(), content, size);
        const auto file_key = stable_identity(inspect(file));
        if (::fsync(file.get()) < 0 || !linked_identity(directory, stage, file_key)) unavailable();
        const PublicationEvidence evidence{work.binding.chain.back(), root.chain.back(), file_key, root.chain, path};
        persist_evidence(directory, "evidence-" + id, evidence.encode());
        prepared_.emplace(id, PreparedCreate{root, path.front(), file_key});
        return id;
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
            if (!linked_identity(work.descriptor, stage, current.file)) unavailable();
            attempted = true;
            if (rename_exclusive(work.descriptor, stage, target.descriptor, current.target) < 0) {
                if (errno != EEXIST) return PublicationOutcome::uncertain;
                reconcile(id, current.root);
                return PublicationOutcome::conflict;
            }
            sync_directory(target.descriptor);
            sync_directory(work.descriptor);
            persist_evidence(work.descriptor, "completed-" + id, current.file);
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

    RecoveryOutcome recover(const std::string& id, const Binding& root) {
        if (prepared_.contains(id)) return RecoveryOutcome::unresolved;
        try { return reconcile(id, root); }
        catch (...) { return RecoveryOutcome::unresolved; }
    }

    void close() {
        prepared_.clear();
        staging_.reset();
    }
};

} // namespace linux_folder
#endif

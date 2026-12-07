#ifndef SWITCHBOARD_DARWIN_PUBLICATION_H
#define SWITCHBOARD_DARWIN_PUBLICATION_H

#include "folder_host.h"

#include <stdio.h>

namespace darwin {

enum class PublicationOutcome { accepted, conflict, unavailable, uncertain };

struct FileSnapshot {
    std::string identity;
    uid_t owner;
    gid_t group;
    mode_t mode;

    bool operator==(const FileSnapshot& other) const {
        return identity == other.identity && owner == other.owner && group == other.group && mode == other.mode;
    }

    bool operator!=(const FileSnapshot& other) const { return !(*this == other); }
};

struct Destination {
    OpenFolder parent;
    std::optional<FileSnapshot> existing;
};

inline bool same_file(const struct stat& a, const struct stat& b) {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_gen == b.st_gen
        && a.st_birthtimespec.tv_sec == b.st_birthtimespec.tv_sec
        && a.st_birthtimespec.tv_nsec == b.st_birthtimespec.tv_nsec;
}

inline std::optional<FileSnapshot> destination_file(const Descriptor& parent, const std::string& name, bool replace) {
    struct stat before {};
    if (::fstatat(parent.get(), name.c_str(), &before, AT_SYMLINK_NOFOLLOW) < 0) {
        if (errno == ENOENT) return {};
        unavailable();
    }
    if (!replace) throw std::system_error(EEXIST, std::generic_category());
    if (!S_ISREG(before.st_mode) || before.st_nlink != 1 || before.st_uid != ::geteuid()) unavailable();
    Descriptor fd(::openat(parent.get(), name.c_str(), O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    struct stat opened {};
    if (::fstat(fd.get(), &opened) < 0 || !same_file(before, opened) || !S_ISREG(opened.st_mode) ||
        opened.st_nlink != 1 || opened.st_uid != ::geteuid()) unavailable();
    const auto identity = inspect(fd);
    if (!inspect(parent).same_mount(identity)) unavailable();
    require_no_acl(fd);
    return FileSnapshot{stable_identity(fd, identity), opened.st_uid, opened.st_gid, static_cast<mode_t>(opened.st_mode & 0777u)};
}

class InlinePublication {
    struct Stage {
        Binding root;
        std::vector<std::string> path;
        bool replace;
        OpenFolder directory;
        std::vector<std::string> parent_chain;
        std::optional<FileSnapshot> previous;
        std::string name;
        Descriptor file;
        bool published = false;

        Stage(Binding root, std::vector<std::string> path, bool replace, OpenFolder staging, const Destination& destination, const std::string& id)
            : root(std::move(root)), path(std::move(path)), replace(replace), directory(std::move(staging)),
              parent_chain(destination.parent.binding.chain), previous(destination.existing), name("stage-" + id),
              file(::openat(directory.descriptor.get(), name.c_str(),
                   O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666)) {}

        ~Stage() {
            if (!published && still_linked()) {
                ::unlinkat(directory.descriptor.get(), name.c_str(), 0);
            }
        }

        bool still_linked() const noexcept {
            struct stat opened {}, linked {};
            return ::fstat(file.get(), &opened) == 0 &&
                ::fstatat(directory.descriptor.get(), name.c_str(), &linked, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISREG(linked.st_mode) && opened.st_nlink == 1 && same_file(opened, linked);
        }
    };

    FolderHost& host_;
    std::optional<Binding> staging_;
    std::unordered_map<std::string, std::unique_ptr<Stage>> stages_;

    static void validate_path(const std::vector<std::string>& path) {
        if (path.empty() || path.size() > 128) unavailable();
        for (const auto& part : path) {
            if (part.empty() || part.size() > 255 || part == "." || part == ".." || reserved(part) ||
                part.find_first_of("/\\:") != std::string::npos ||
                std::any_of(part.begin(), part.end(), [](unsigned char ch) { return ch < 0x20; }))
                unavailable();
        }
    }

    OpenFolder staging() const {
        if (!staging_) unavailable();
        auto folder = host_.publication_staging(staging_->path);
        if (folder.binding.chain != staging_->chain) unavailable();
        return folder;
    }

    Destination destination(const Binding& binding, const std::vector<std::string>& path, bool replace) const {
        auto parent = host_.publication_parent(binding, path);
        auto existing = destination_file(parent.descriptor, path.back(), replace);
        if (!existing) require_no_acl(parent.descriptor);
        return {std::move(parent), std::move(existing)};
    }

public:
    InlinePublication(FolderHost& host, const std::optional<std::string>& staging_path) : host_(host) {
        if (staging_path) staging_ = host_.publication_staging(*staging_path).binding;
    }

    std::string prepare(const std::string& id, const Binding& root, const std::vector<std::string>& path, bool replace,
                        const unsigned char* content, size_t size) {
        validate_path(path);
        if (id.size() != 64 || id.find_first_not_of("0123456789abcdef") != std::string::npos ||
            stages_.count(id) || size > 524288 || stages_.size() >= 32) unavailable();
        auto stage_folder = staging();
        auto target = destination(root, path, replace);
        if (!inspect(stage_folder.descriptor).same_mount(inspect(target.parent.descriptor))) unavailable();
        auto stage = std::make_unique<Stage>(root, path, replace, std::move(stage_folder), target, id);
        require_no_acl(stage->file);
        struct stat parent {}, file {};
        if (::fstat(target.parent.descriptor.get(), &parent) < 0 || ::fstat(stage->file.get(), &file) < 0) unavailable();
        const auto group = stage->previous ? stage->previous->group : parent.st_gid;
        const auto mode = stage->previous ? stage->previous->mode : file.st_mode & 0777;
        if (::fchown(stage->file.get(), ::geteuid(), group) < 0 || ::fchmod(stage->file.get(), mode) < 0) unavailable();

        for (size_t written = 0; written < size;) {
            const auto count = ::write(stage->file.get(), content + written, size - written);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) unavailable();
            written += static_cast<size_t>(count);
        }
        if (::fsync(stage->file.get()) < 0 || !stage->still_linked()) unavailable();
        stages_.emplace(id, std::move(stage));
        return id;
    }

    PublicationOutcome publish(const std::string& id) {
        auto entry = stages_.extract(id);
        if (entry.empty()) return PublicationOutcome::unavailable;
        auto& stage = *entry.mapped();
        try {
            auto trusted_staging = staging();
            auto target = destination(stage.root, stage.path, stage.replace);
            if (target.parent.binding.chain != stage.parent_chain || target.existing != stage.previous ||
                trusted_staging.binding.chain != stage.directory.binding.chain || !stage.still_linked() ||
                !inspect(stage.directory.descriptor).same_mount(inspect(target.parent.descriptor)))
                return PublicationOutcome::unavailable;

            // This descriptor-relative rename is the first externally visible effect.
            const auto result = stage.previous
                ? ::renameat(stage.directory.descriptor.get(), stage.name.c_str(),
                             target.parent.descriptor.get(), stage.path.back().c_str())
                : ::renameatx_np(stage.directory.descriptor.get(), stage.name.c_str(),
                                 target.parent.descriptor.get(), stage.path.back().c_str(), RENAME_EXCL);
            if (result < 0) {
                if (errno == EEXIST) return PublicationOutcome::conflict;
                return PublicationOutcome::uncertain;
            }
            stage.published = true;
            if (::fsync(target.parent.descriptor.get()) < 0 || ::fsync(stage.directory.descriptor.get()) < 0)
                return PublicationOutcome::uncertain;
            return PublicationOutcome::accepted;
        } catch (const std::system_error& error) {
            return error.code().value() == EEXIST ? PublicationOutcome::conflict : PublicationOutcome::unavailable;
        } catch (...) {
            return PublicationOutcome::unavailable;
        }
    }

    void discard(const std::string& id) { stages_.erase(id); }
    void close() { stages_.clear(); }
};

}
#endif

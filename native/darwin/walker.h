#ifndef SWITCHBOARD_DARWIN_WALKER_H
#define SWITCHBOARD_DARWIN_WALKER_H

#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace darwin {

class Descriptor {
public:
    explicit Descriptor(int fd) : fd_(fd) {
        if (fd < 0) throw std::system_error(errno, std::generic_category());
    }
    ~Descriptor() { if (fd_ >= 0) ::close(fd_); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor(Descriptor&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    Descriptor& operator=(Descriptor&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) ::close(fd_);
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }
    int get() const { return fd_; }

private:
    int fd_;
};

struct Identity {
    fsid_t mount;
    dev_t device;
    ino_t inode;
    uint32_t generation;
    timespec birth;

    bool same_mount(const Identity& other) const {
        return device == other.device && std::memcmp(&mount, &other.mount, sizeof(mount)) == 0;
    }

    bool operator==(const Identity& other) const {
        return same_mount(other) && inode == other.inode && generation == other.generation
            && birth.tv_sec == other.birth.tv_sec && birth.tv_nsec == other.birth.tv_nsec;
    }
};

inline Identity inspect(const Descriptor& descriptor) {
    struct stat status {};
    struct statfs filesystem {};
    if (::fstat(descriptor.get(), &status) < 0 || ::fstatfs(descriptor.get(), &filesystem) < 0)
        throw std::system_error(errno, std::generic_category());
    if (std::strcmp(filesystem.f_fstypename, "apfs") != 0 || !(filesystem.f_flags & MNT_LOCAL)
        || status.st_birthtimespec.tv_sec <= 0)
        throw std::system_error(ENOTSUP, std::generic_category());
    return {filesystem.f_fsid, status.st_dev, status.st_ino, status.st_gen, status.st_birthtimespec};
}

class Walker {
public:
    explicit Walker(std::vector<Identity> excluded) : excluded_(std::move(excluded)) {}

    // Parents must come from an already approved anchor or a previous call.
    Descriptor child_directory(const Descriptor& parent, const std::string& component) const {
        if (component.empty() || component == "." || component == ".."
            || component.find('/') != std::string::npos || component.find('\0') != std::string::npos)
            throw std::system_error(EINVAL, std::generic_category());
        const auto parent_identity = inspect(parent);
        reject_private(parent_identity);
        Descriptor child(::openat(parent.get(), component.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        const auto child_identity = inspect(child);
        if (!parent_identity.same_mount(child_identity))
            throw std::system_error(EXDEV, std::generic_category());
        reject_private(child_identity);
        return child;
    }

private:
    void reject_private(const Identity& identity) const {
        for (const auto& excluded : excluded_)
            if (identity == excluded) throw std::system_error(EACCES, std::generic_category());
    }

    std::vector<Identity> excluded_;
};

}
#endif

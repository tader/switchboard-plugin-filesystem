#ifndef SWITCHBOARD_LINUX_WALKER_H
#define SWITCHBOARD_LINUX_WALKER_H

#include <fcntl.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace linux_folder {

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
    int get() const noexcept { return fd_; }

private:
    int fd_;
};

struct Identity {
    std::uint64_t mount;
    std::uint64_t unique_mount;
    std::uint32_t major;
    std::uint32_t minor;
    std::uint64_t inode;
    std::int64_t birth_seconds;
    std::uint32_t birth_nanos;

    bool operator==(const Identity&) const = default;

    // A bind mount gives the same object a different mount ID.
    bool same_object(const Identity& other) const {
        return major == other.major && minor == other.minor && inode == other.inode &&
            birth_seconds == other.birth_seconds && birth_nanos == other.birth_nanos;
    }
};

inline Identity inspect(const Descriptor& descriptor) {
    constexpr unsigned required = STATX_MNT_ID | STATX_INO | STATX_BTIME;
    struct statx value {};
    if (::syscall(SYS_statx, descriptor.get(), "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
                  required, &value) < 0)
        throw std::system_error(errno, std::generic_category());
    if ((value.stx_mask & required) != required || !value.stx_ino || !value.stx_mnt_id)
        throw std::system_error(ENOTSUP, std::generic_category());
    // Linux UAPI STATX_MNT_ID_UNIQUE, available even with older build headers.
    constexpr unsigned unique_mount = 0x00004000;
    struct statx unique {};
    if (::syscall(SYS_statx, descriptor.get(), "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
                  unique_mount, &unique) < 0 ||
        !(unique.stx_mask & unique_mount) || !unique.stx_mnt_id)
        throw std::system_error(ENOTSUP, std::generic_category());
    return {value.stx_mnt_id, unique.stx_mnt_id, value.stx_dev_major, value.stx_dev_minor,
            value.stx_ino, value.stx_btime.tv_sec, value.stx_btime.tv_nsec};
}

inline void require_supported_filesystem(const Descriptor& descriptor) {
    struct statfs filesystem {};
    if (::fstatfs(descriptor.get(), &filesystem) < 0)
        throw std::system_error(errno, std::generic_category());
    constexpr decltype(filesystem.f_type) zfs_magic = 0x2fc12fc1;
    if (filesystem.f_type != EXT4_SUPER_MAGIC && filesystem.f_type != XFS_SUPER_MAGIC &&
        filesystem.f_type != zfs_magic)
        throw std::system_error(ENOTSUP, std::generic_category());
}

inline void validate_component(const std::string& component) {
    if (component.empty() || component == "." || component == ".." ||
        component.find('/') != std::string::npos || component.find('\0') != std::string::npos)
        throw std::system_error(EINVAL, std::generic_category());
}

inline Descriptor open_component(const Descriptor& parent, const std::string& component, bool directory, bool same_mount) {
    validate_component(component);
    struct open_how how {};
    how.flags = O_PATH | O_CLOEXEC | (directory ? O_DIRECTORY : 0);
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    if (same_mount) how.resolve |= RESOLVE_NO_XDEV;
    return Descriptor(static_cast<int>(::syscall(SYS_openat2, parent.get(), component.c_str(), &how, sizeof(how))));
}

// Read the mount namespace only after opening the descriptor. The descriptor
// pins the mount while its ordinary ID is resolved against mountinfo.
inline void require_whole_mount(const Identity& identity) {
    std::ifstream table("/proc/self/mountinfo");
    if (!table) throw std::system_error(ENOTSUP, std::generic_category());
    std::string line;
    while (std::getline(table, line)) {
        std::istringstream record(line);
        std::uint64_t mount, parent;
        std::string device, root;
        if (!(record >> mount >> parent >> device >> root)) break;
        if (mount != identity.mount) continue;
        if (root == "/" && device == std::to_string(identity.major) + ":" + std::to_string(identity.minor)) return;
        break;
    }
    throw std::system_error(ENOTSUP, std::generic_category());
}

struct OpenChain {
    Descriptor descriptor;
    std::vector<Identity> chain;
};

class Walker {
public:
    explicit Walker(std::vector<Identity> excluded) : excluded_(std::move(excluded)) {}

    // Use only for service-configured anchors or exclusions, never a peer-supplied path.
    Descriptor anchor(const std::string& absolute, bool directory = true) const {
        return open_chain(absolute, directory).descriptor;
    }

    OpenChain open_chain(const std::string& absolute, bool directory = true) const {
        if (absolute.empty() || absolute.front() != '/' || absolute.size() >= 4096)
            throw std::system_error(EINVAL, std::generic_category());
        Descriptor current(::open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
        std::vector<Identity> chain{inspect(current)};
        require_whole_mount(chain.back());
        reject_private(chain.back());
        if (absolute != "/") {
            for (std::size_t offset = 1; ; ) {
                if (chain.size() >= 129) throw std::system_error(EINVAL, std::generic_category());
                const auto slash = absolute.find('/', offset);
                const auto last = slash == std::string::npos;
                auto child = open_component(current, absolute.substr(offset, slash - offset), !last || directory, false);
                const auto identity = inspect(child);
                if (identity.unique_mount != chain.back().unique_mount) require_whole_mount(identity);
                reject_private(identity);
                chain.push_back(identity);
                current = std::move(child);
                if (last) break;
                offset = slash + 1;
            }
        }
        require_supported_filesystem(current);
        return {std::move(current), std::move(chain)};
    }

    // The parent descriptor comes from anchor() or a previous child_directory().
    // A pin identifies the object, not its current path after rename. A binding
    // consumer must revalidate the complete ancestor chain before using it.
    Descriptor child_directory(const Descriptor& parent, const std::string& component) const {
        require_supported_filesystem(parent);
        const auto origin = inspect(parent);
        reject_private(origin);
        auto child = open_component(parent, component, true, true);
        const auto identity = inspect(child);
        if (identity.unique_mount != origin.unique_mount)
            throw std::system_error(EXDEV, std::generic_category());
        reject_private(identity);
        return child;
    }

private:
    void reject_private(const Identity& identity) const {
        for (const auto& excluded : excluded_)
            if (identity.same_object(excluded))
                throw std::system_error(EACCES, std::generic_category());
    }

    std::vector<Identity> excluded_;
};

} // namespace linux_folder
#endif

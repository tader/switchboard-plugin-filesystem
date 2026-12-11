#ifndef SWITCHBOARD_LINUX_PUBLICATION_EVIDENCE_H
#define SWITCHBOARD_LINUX_PUBLICATION_EVIDENCE_H

#include "folder_host.h"

#include <charconv>
#include <sstream>
#include <sys/xattr.h>

namespace linux_folder {

inline void require_no_acl(const Descriptor& descriptor, bool directory = false) {
    if (::fgetxattr(descriptor.get(), "system.posix_acl_access", nullptr, 0) >= 0 || errno != ENODATA) unavailable();
    if (directory && (::fgetxattr(descriptor.get(), "system.posix_acl_default", nullptr, 0) >= 0 || errno != ENODATA))
        unavailable();
}

inline Descriptor open_directory(const Descriptor& descriptor) {
    return Descriptor(::openat(descriptor.get(), ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
}

inline void write_bytes(int fd, const unsigned char* content, size_t size) {
    for (size_t written = 0; written < size;) {
        const auto count = ::write(fd, content + written, size - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) unavailable();
        written += static_cast<size_t>(count);
    }
}

inline void sync_directory(const Descriptor& directory) {
    if (::fsync(directory.get()) < 0) unavailable();
}

inline void persist_evidence(const Descriptor& directory, const std::string& name, const std::string& content) {
    Descriptor file(::openat(directory.get(), name.c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    // Enforce service-only mode even under an unusually restrictive process umask.
    if (::fchmod(file.get(), 0600) < 0) unavailable();
    write_bytes(file.get(), reinterpret_cast<const unsigned char*>(content.data()), content.size());
    if (::fsync(file.get()) < 0) unavailable();
    sync_directory(directory);
}

inline std::optional<Descriptor> evidence_file(const Descriptor& directory, const std::string& name) {
    struct stat expected {};
    if (::fstatat(directory.get(), name.c_str(), &expected, AT_SYMLINK_NOFOLLOW) < 0) {
        if (errno == ENOENT) return {};
        unavailable();
    }
    const auto trusted = [](const struct stat& status) {
        return S_ISREG(status.st_mode) && status.st_nlink == 1 && status.st_uid == ::geteuid()
            && (status.st_mode & 07777) == 0600;
    };
    if (!trusted(expected)) unavailable();
    Descriptor file(::openat(directory.get(), name.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    struct stat status {};
    if (::fstat(file.get(), &status) < 0 || !trusted(status) ||
        status.st_dev != expected.st_dev || status.st_ino != expected.st_ino ||
        inspect(directory).unique_mount != inspect(file).unique_mount) unavailable();
    require_no_acl(file);
    return file;
}

inline std::optional<std::string> read_evidence(const Descriptor& directory, const std::string& name) {
    const auto file = evidence_file(directory, name);
    if (!file) return {};
    std::string content;
    char buffer[1024];
    for (;;) {
        const auto count = ::read(file->get(), buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 || content.size() + static_cast<size_t>(count) > 65536) unavailable();
        if (count == 0) return content;
        content.append(buffer, static_cast<size_t>(count));
    }
}

inline bool linked_identity(const Descriptor& directory, const std::string& name, const std::string& identity) {
    try {
        const auto file = open_component(directory, name, false, true);
        struct stat status {};
        return ::fstat(file.get(), &status) == 0 && S_ISREG(status.st_mode) && status.st_nlink == 1 &&
            status.st_uid == ::geteuid() && stable_identity(inspect(file)) == identity;
    } catch (const std::system_error& error) {
        if (error.code().value() == ENOENT) return false;
        throw;
    }
}

struct PublicationEvidence {
    std::string staging;
    std::string root;
    std::string staged_file;
    std::vector<std::string> parent;
    std::vector<std::string> path;

    std::string encode() const {
        std::ostringstream stream;
        stream << "linux-publication-v1\n" << staging << '\n' << root << '\n' << staged_file << '\n';
        for (const auto* entries : {&parent, &path}) {
            stream << entries->size() << '\n';
            for (const auto& entry : *entries) stream << entry << '\n';
        }
        return stream.str();
    }

    static PublicationEvidence decode(const std::string& content) {
        std::istringstream stream(content);
        const auto line = [&] {
            std::string result;
            if (!std::getline(stream, result) || result.empty() || stream.eof() ||
                result.size() > 255 || result.find('\0') != std::string::npos) unavailable();
            return result;
        };
        const auto vector = [&](size_t limit) {
            const auto count = line();
            size_t length = 0;
            const auto parsed = std::from_chars(count.data(), count.data() + count.size(), length);
            if (parsed.ec != std::errc() || parsed.ptr != count.data() + count.size() ||
                length == 0 || length > limit) unavailable();
            std::vector<std::string> result;
            result.reserve(length);
            for (size_t i = 0; i < length; ++i) result.push_back(line());
            return result;
        };
        if (line() != "linux-publication-v1") unavailable();
        PublicationEvidence result{line(), line(), line(), vector(257), vector(128)};
        if (stream.peek() != std::char_traits<char>::eof()) unavailable();
        return result;
    }
};

}
#endif

#include "publication_evidence.h"
#include <endian.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <sys/mount.h>

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>

namespace fs = std::filesystem;
using linux_folder::Walker;

void rejected(const std::function<void()>& operation, int code) {
    try {
        operation();
    } catch (const std::system_error& error) {
        assert(error.code().value() == code);
        return;
    }
    std::abort();
}

int main(int argc, char** argv) {
    assert(argc == 2 || argc == 4 || (argc == 3 && std::string(argv[2]) == "--mount-replacement"));
    auto pattern = fs::canonical(argv[1]).string() + "/linux-folder-walker-XXXXXX";
    const auto* scratch = ::mkdtemp(pattern.data());
    assert(scratch);
    const fs::path directory(scratch);
    struct Cleanup {
        fs::path directory;
        ~Cleanup() { std::error_code ignored; fs::remove_all(directory, ignored); }
    } cleanup{directory};

    fs::create_directories(directory / "eligible" / "child");
    fs::create_directories(directory / "private" / "child");
    fs::create_directory_symlink(directory / "eligible", directory / "symlink");
    Walker service({});
    const auto private_folder = service.anchor((directory / "private").string());
    Walker picker({linux_folder::inspect(private_folder)});
    const auto root = picker.anchor(directory.string());
    const auto eligible = picker.child_directory(root, "eligible");
    const auto acl_directory = linux_folder::open_directory(eligible);
    struct DefaultAcl {
        posix_acl_xattr_header header;
        posix_acl_xattr_entry entries[3];
    };
    const auto unused = htole32(static_cast<std::uint32_t>(ACL_UNDEFINED_ID));
    const DefaultAcl acl{{htole32(POSIX_ACL_XATTR_VERSION)}, {
        {htole16(ACL_USER_OBJ), htole16(7), unused},
        {htole16(ACL_GROUP_OBJ), htole16(5), unused},
        {htole16(ACL_OTHER), htole16(0), unused},
    }};
    assert(::fsetxattr(acl_directory.get(), "system.posix_acl_default", &acl, sizeof(acl), 0) == 0);
    try {
        linux_folder::require_no_acl(acl_directory, true);
        std::abort();
    } catch (const linux_folder::FolderUnavailable&) {}
    assert(::fremovexattr(acl_directory.get(), "system.posix_acl_default") == 0);

    auto child = picker.child_directory(eligible, "child");
    assert(linux_folder::inspect(child).mount == linux_folder::inspect(root).mount);
    rejected([&] { picker.child_directory(root, ".."); }, EINVAL);
    rejected([&] { picker.child_directory(root, "eligible/child"); }, EINVAL);
    rejected([&] { picker.child_directory(root, "symlink"); }, ELOOP);
    rejected([&] { picker.child_directory(root, "private"); }, EACCES);
    rejected([&] { picker.anchor((directory / "private" / "child").string()); }, EACCES);

    fs::rename(directory / "private", directory / "renamed");
    rejected([&] { picker.child_directory(root, "renamed"); }, EACCES);
    rejected([&] { service.anchor("/proc"); }, ENOTSUP);
    const linux_folder::Descriptor filesystem_root(::open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
    rejected([&] { linux_folder::open_component(filesystem_root, "proc", true, true); }, EXDEV);

    if (argc == 4) {
        rejected([&] { service.anchor(argv[2]); }, ENOTSUP);
        const auto whole = service.anchor(argv[3]);
        assert(linux_folder::inspect(whole).same_object(linux_folder::inspect(filesystem_root)));
    }

    fs::create_directories(directory / "healthy" / "inside");
    fs::create_directory(directory / "missing");
    linux_folder::FolderHost host({(directory / "healthy").string(), (directory / "missing").string()},
                                 {(directory / "renamed").string()});
    const auto location = host.open("draft", {}).token;
    fs::remove(directory / "missing");
    const auto places = host.browse("draft", location, {});
    assert(places.children.size() == 1 && places.children.front().name == "healthy");
    bool changed = false;
    try {
        host.browse("draft", places.children.front().location, {}, [&] {
            fs::rename(directory / "healthy", directory / "moved");
            fs::create_directory(directory / "healthy");
            changed = true;
        });
        std::abort();
    } catch (const linux_folder::FolderUnavailable&) { assert(changed); }

    if (argc == 3) {
        const auto source = directory / "source";
        const auto alias = directory / "whole";
        fs::create_directory(source);
        fs::create_directory(alias);
        assert(::mount("tmpfs", source.c_str(), "tmpfs", 0, "size=1m") == 0);
        const auto observe_mount = [&] {
            auto descriptor = linux_folder::Descriptor(::open(alias.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
            const auto identity = linux_folder::inspect(descriptor);
            linux_folder::require_whole_mount(identity);
            return identity;
        };
        assert(::mount(source.c_str(), alias.c_str(), nullptr, MS_BIND, nullptr) == 0);
        const auto original = observe_mount();
        assert(::umount(alias.c_str()) == 0);
        assert(::mount(source.c_str(), alias.c_str(), nullptr, MS_BIND, nullptr) == 0);
        const auto replacement = observe_mount();
        assert(original.same_object(replacement));
        assert(original.unique_mount != replacement.unique_mount);
        assert(::umount(alias.c_str()) == 0);
        assert(::umount(source.c_str()) == 0);
    }

    std::cout << "Linux anchored directory containment checks passed\n";
}

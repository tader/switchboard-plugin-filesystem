#include "walker.h"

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
    assert(argc == 2 || argc == 4);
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

    std::cout << "Linux anchored directory containment checks passed\n";
}

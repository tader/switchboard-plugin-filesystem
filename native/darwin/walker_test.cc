#include "walker.h"

#include <cassert>
#include <filesystem>
#include <iostream>

template <class Operation>
void rejects(Operation operation) {
    try {
        operation();
    } catch (const std::system_error&) {
        return;
    }
    throw std::runtime_error("expected rejection");
}

int main() {
    namespace fs = std::filesystem;
    char location[] = "/tmp/switchboard-darwin-walker.XXXXXX";
    if (!::mkdtemp(location))
        throw std::system_error(errno, std::generic_category());
    struct Cleanup {
        fs::path path;
        ~Cleanup() { std::error_code error; fs::remove_all(path, error); }
    } cleanup{location};

    const fs::path root(location);
    fs::create_directory(root / "eligible");
    fs::create_directory(root / "private");
    fs::create_directory_symlink(root / "eligible", root / "link");
    darwin::Descriptor anchor(::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    auto private_dir = darwin::Walker({}).child_directory(anchor, "private");
    darwin::Walker walker({darwin::inspect(private_dir)});
    assert(darwin::inspect(walker.child_directory(anchor, "eligible")).same_mount(darwin::inspect(anchor)));
    rejects([&] { walker.child_directory(anchor, "private"); });
    rejects([&] { walker.child_directory(anchor, "link"); });
    rejects([&] { walker.child_directory(anchor, ".."); });
    rejects([&] { walker.child_directory(anchor, "eligible/child"); });
    fs::rename(root / "private", root / "renamed");
    rejects([&] { walker.child_directory(anchor, "renamed"); });
    std::cout << "Darwin directory walker checks passed\n";
}

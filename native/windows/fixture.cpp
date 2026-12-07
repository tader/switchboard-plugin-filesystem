#include "containment.h"
#include <winioctl.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace filesystem_windows;

namespace {

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template<typename Action>
void reject(Failure expected, Action action) {
    try {
        action();
    } catch (Failure actual) {
        require(actual == expected, "unexpected rejection");
        return;
    }
    throw std::runtime_error("unsafe object was accepted");
}

void create_junction(const fs::path& junction, const fs::path& target) {
    require(fs::create_directory(junction), "cannot create junction directory");
    const auto raw = CreateFileW(junction.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(raw != INVALID_HANDLE_VALUE, "cannot open junction directory");
    const Handle handle(raw);

    struct {
        DWORD tag;
        WORD data_length;
        WORD reserved;
        WORD substitute_offset;
        WORD substitute_length;
        WORD print_offset;
        WORD print_length;
        wchar_t names[2 * MAX_PATH + 8];
    } record{};
    const auto substitute = L"\\??\\" + target.native();
    const auto& print = target.native();
    const auto print_start = substitute.size() + 1;
    const auto names_length = print_start + print.size() + 1;
    require(names_length <= std::size(record.names), "junction fixture target is too long");
    std::ranges::copy(substitute, record.names);
    std::ranges::copy(print, record.names + print_start);
    record.tag = IO_REPARSE_TAG_MOUNT_POINT;
    record.substitute_length = static_cast<WORD>(substitute.size() * sizeof(wchar_t));
    record.print_offset = static_cast<WORD>(print_start * sizeof(wchar_t));
    record.print_length = static_cast<WORD>(print.size() * sizeof(wchar_t));
    record.data_length = static_cast<WORD>(4 * sizeof(WORD) + names_length * sizeof(wchar_t));
    DWORD returned = 0;
    require(DeviceIoControl(handle.get(), FSCTL_SET_REPARSE_POINT, &record,
                            sizeof(DWORD) + 2 * sizeof(WORD) + record.data_length,
                            nullptr, 0, &returned, nullptr) != FALSE, "cannot set NTFS mount-point reparse data");
}

class Fixture {
public:
    Fixture() {
        wchar_t temp[MAX_PATH]{};
        const auto length = GetTempPathW(std::size(temp), temp);
        require(length && length < std::size(temp), "cannot find scratch directory");
        auto candidate = fs::path(temp) / (L"filesystem-containment-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
        require(fs::create_directory(candidate), "cannot create scratch directory");
        path = std::move(candidate);
    }

    ~Fixture() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }

    fs::path path;
};

}

int wmain(int argc, wchar_t** argv) {
    const char* step = "fixture setup";
    try {
        const bool require_symlink = argc == 2 && std::wstring_view(argv[1]) == L"--require-symlink";
        require(argc == 1 || require_symlink, "usage: fixture [--require-symlink]");
        Fixture scratch;
        const auto parent = scratch.path / L"parent";
        const auto visible = parent / L"Visible";
        const auto hidden = parent / L"Private";
        const auto outside = scratch.path / L"outside.txt";
        const auto private_config = parent / L"private-config.txt";
        const auto junction = parent / L"junction";
        const auto outside_directory = scratch.path / L"outside-directory";
        fs::create_directories(visible);
        fs::create_directory(outside_directory);
        fs::create_directory(hidden);
        fs::create_directory(parent / L".switchboard-staging");
        std::ofstream(outside) << "outside";
        std::ofstream(private_config) << "private";
        std::ofstream(visible / L"readme.txt") << "hello";
        fs::create_hard_link(outside, parent / L"hardlink.txt");
        create_junction(junction, outside_directory);
        require(fs::equivalent(junction, outside_directory), "junction does not resolve to the fixture target");

        const bool linked = CreateSymbolicLinkW((parent / L"redirect.txt").c_str(), outside.c_str(),
                                                0x2) != FALSE;
        if (!linked) {
            require(GetLastError() == ERROR_PRIVILEGE_NOT_HELD && !require_symlink,
                    "real file symlink required but could not be created");
            std::cout << "SKIP real file symlink (creation privilege unavailable)\n";
        }

        std::vector<Identity> observed;
        {
            const PrivateObjects none{};
            step = "open parent";
            const auto directory = open_directory(parent.native(), none);
            step = "reject direct and nested junction traversal";
            reject(Failure::invalid_path, [&] { open_directory(junction.native(), none); });
            reject(Failure::invalid_path, [&] { open_directory((junction / L"nested").native(), none); });
            reject(Failure::invalid_path, [&] { inspect_private_path(junction.native()); });
            step = "fixed-volume entry";
            const auto volume_path = parent.root_path().native();
            const auto volume = open_directory(volume_path, none);
            require(volume.chain.size() == 1 && volume.leaf().policy == DirectoryPolicy::browse_only,
                    "volume entry must be browse-only");
            const std::array volume_identity{volume.leaf().identity};
            reject(Failure::invalid_path, [&] { bind_directory(volume_path, volume_identity, none); });
            const auto& top_directory = directory.chain.at(1);
            const auto eligible_entries = list_directories(volume.leaf(), none);
            require(std::ranges::find(eligible_entries, DirectoryEntry{top_directory.name, DirectoryPolicy::eligible})
                        != eligible_entries.end(), "volume listing lost the known eligible child");
            const std::array top_ancestors{top_directory.identity};
            const PrivateObjects volume_policy{{}, top_ancestors};
            const auto top_entries = list_directories(volume.leaf(), volume_policy);
            require(std::ranges::find(top_entries, DirectoryEntry{top_directory.name, DirectoryPolicy::browse_only})
                        != top_entries.end(), "volume listing lost the known browse-only child");

            step = "inspect configured private paths";
            const auto private_object = inspect_private_path(hidden.native());
            const auto stage = inspect_private_path((parent / L".switchboard-staging").native());
            const auto private_file = inspect_private_path(private_config.native());
            require(stage.back().directory && !private_file.back().directory,
                    "private inspection lost the configured object type");
            reject(Failure::invalid_path, [&] { open_directory((parent / L".switchboard-staging").native(), none); });
            const std::array hidden_ids{private_object.back().identity, stage.back().identity,
                                        private_file.back().identity};
            const std::array ancestor_ids{directory.leaf().identity};
            const PrivateObjects policy{hidden_ids, ancestor_ids};
            step = "private-object filtering";
            const auto listing = open_directory(parent.native(), policy);
            require(listing.leaf().policy == DirectoryPolicy::browse_only, "ancestor became selectable");
            step = "initial directory listing";
            const std::vector<DirectoryEntry> expected{{L"Visible", DirectoryPolicy::eligible}};
            require(list_directories(listing.leaf(), policy) == expected,
                    "private or reserved directory leaked into listing, or eligible sibling omitted");
            reject(Failure::listing_limit, [&] { list_directories(listing.leaf(), policy, 1); });
            step = "repeated directory listing";
            require(list_directories(listing.leaf(), policy) == expected,
                    "repeated listing inherited an exhausted cursor");
            reject(Failure::invalid_path, [&] { open_directory(hidden.native(), policy); });
            reject(Failure::invalid_path, [&] { open_child(listing.leaf(), L"private-config.txt", policy); });
            reject(Failure::invalid_path, [&] { bind_directory(parent.native(), {}, policy); });
            reject(Failure::invalid_path, [&] { open_child(listing.leaf(), L"hardlink.txt", policy); });
            reject(Failure::invalid_path, [&] { open_child(listing.leaf(), L"..", policy); });
            reject(Failure::invalid_path, [&] { open_child(listing.leaf(), L"Visible:stream", policy); });
            if (linked) {
                reject(Failure::invalid_path, [&] { open_child(listing.leaf(), L"redirect.txt", policy); });
            }
            step = "bind and read";
            auto selection = open_directory((parent / L"visible").native(), policy);
            require(selection.leaf().name == L"Visible", "actual leaf spelling was lost");
            for (const auto& entry : selection.chain) observed.push_back(entry.identity);
            const auto bound = bind_directory(visible.native(), observed, policy);
            step = "selection under revised policy";
            const std::array revised_ancestors{directory.leaf().identity, bound.leaf().identity};
            const PrivateObjects revised{hidden_ids, revised_ancestors};
            require(list_directories(listing.leaf(), revised) ==
                        std::vector<DirectoryEntry>{{L"Visible", DirectoryPolicy::browse_only}},
                    "listing lost the revised eligibility");
            reject(Failure::invalid_path, [&] { bind_directory(visible.native(), observed, revised); });
            const std::array revised_hidden{private_object.back().identity, bound.leaf().identity};
            const PrivateObjects hidden_revision{revised_hidden, revised_ancestors};
            require(list_directories(listing.leaf(), hidden_revision).empty(),
                    "hidden identity did not take precedence");
            reject(Failure::invalid_path, [&] { list_directories(bound.leaf(), hidden_revision); });
            reject(Failure::invalid_path, [&] { open_child(bound.leaf(), L"readme.txt", hidden_revision); });
            step = "bind and read";
            auto altered_identity = observed;
            altered_identity.back().file.back() ^= 1;
            reject(Failure::changed_identity, [&] {
                bind_directory(visible.native(), altered_identity, policy);
            });
            std::error_code rename_error;
            fs::rename(parent, scratch.path / L"moved-parent", rename_error);
            require(static_cast<bool>(rename_error), "bound directory did not pin its ancestor");
            const auto file = open_child(bound.leaf(), L"readme.txt", policy);
            char bytes[5]{};
            DWORD count = 0;
            require(ReadFile(file.handle.get(), bytes, sizeof(bytes), &count, nullptr) &&
                    std::string_view(bytes, count) == "hello", "bound read did not return fixture contents");
        }
        step = "replacement rejection";
        fs::rename(visible, parent / L"old");
        fs::create_directory(visible);
        reject(Failure::changed_identity, [&] { bind_directory(visible.native(), observed, {}); });
        std::cout << "Windows containment fixture passed\n";
        return 0;
    } catch (Failure failure) {
        std::cerr << step << ": unexpected containment error " << static_cast<int>(failure) << '\n';
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
    }
    return 1;
}

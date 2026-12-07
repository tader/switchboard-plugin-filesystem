#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "containment.h"
#include <winternl.h>

#include <algorithm>
#include <bit>
#include <cstddef>

namespace filesystem_windows {
namespace {

bool equal(std::wstring_view first, std::wstring_view second, bool ignore_case = true) {
    return CompareStringOrdinal(first.data(), static_cast<int>(first.size()),
                                second.data(), static_cast<int>(second.size()),
                                ignore_case) == CSTR_EQUAL;
}

bool starts_with(std::wstring_view value, std::wstring_view prefix) {
    return value.size() >= prefix.size() && equal(value.substr(0, prefix.size()), prefix);
}

bool valid_leaf(std::wstring_view name, bool allow_staging) {
    if (name.empty() || name.size() > 255 || name.back() == L' ' || name.back() == L'.' ||
        (!allow_staging && equal(name, L".switchboard-staging")) ||
        starts_with(name, L".switchboard-permissions-")) {
        return false;
    }
    if (std::ranges::any_of(name, [](wchar_t ch) {
        return ch < 32 || std::wstring_view(L"<>:\"/\\|?*").find(ch) != std::wstring_view::npos;
    })) {
        return false;
    }
    auto stem = name.substr(0, name.find(L'.'));
    while (!stem.empty() && stem.back() == L' ') stem.remove_suffix(1);
    for (auto device : {L"CON", L"PRN", L"AUX", L"NUL", L"CLOCK$", L"CONIN$", L"CONOUT$"}) {
        if (equal(stem, device)) return false;
    }
    return !(stem.size() == 4 && (starts_with(stem, L"COM") || starts_with(stem, L"LPT")) &&
             std::wstring_view(L"123456789\u00b9\u00b2\u00b3").find(stem.back()) != std::wstring_view::npos);
}

template<typename Record>
Record information(HANDLE handle, FILE_INFO_BY_HANDLE_CLASS kind) {
    Record record{};
    if (!GetFileInformationByHandleEx(handle, kind, &record, sizeof(record))) {
        throw Failure::unavailable;
    }
    return record;
}

DirectoryPolicy policy_for(const Identity& identity, PrivateObjects private_objects) {
    if (std::ranges::find(private_objects.hidden, identity) != private_objects.hidden.end()) {
        throw Failure::invalid_path;
    }
    return std::ranges::find(private_objects.browse_only, identity) != private_objects.browse_only.end()
        ? DirectoryPolicy::browse_only : DirectoryPolicy::eligible;
}

Object inspect(Handle handle, PrivateObjects private_objects) {
    const auto tag = information<FILE_ATTRIBUTE_TAG_INFO>(handle.get(), FileAttributeTagInfo);
    if (GetFileType(handle.get()) != FILE_TYPE_DISK ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        throw Failure::invalid_path;
    }
    const auto standard = information<FILE_STANDARD_INFO>(handle.get(), FileStandardInfo);
    if (standard.DeletePending || (!standard.Directory && standard.NumberOfLinks != 1)) {
        throw Failure::invalid_path;
    }
    const auto id = information<FILE_ID_INFO>(handle.get(), FileIdInfo);
    const auto basic = information<FILE_BASIC_INFO>(handle.get(), FileBasicInfo);
    Identity identity{id.VolumeSerialNumber, {}, static_cast<std::uint64_t>(basic.CreationTime.QuadPart)};
    std::ranges::copy(id.FileId.Identifier, identity.file.begin());
    return {std::move(handle), identity, {}, standard.Directory != FALSE, policy_for(identity, private_objects)};
}

std::wstring actual_leaf(HANDLE handle) {
    // FILE_NAME_INFO for FileNormalizedNameInfo contains a counted UTF-16 path.
    constexpr auto capacity = 32768;
    alignas(FILE_NAME_INFO) std::array<std::byte, offsetof(FILE_NAME_INFO, FileName) +
                                                       capacity * sizeof(wchar_t)> buffer{};
    if (!GetFileInformationByHandleEx(handle, FileNormalizedNameInfo, buffer.data(),
                                      static_cast<DWORD>(buffer.size()))) {
        throw Failure::unavailable;
    }
    const auto* record = reinterpret_cast<const FILE_NAME_INFO*>(buffer.data());
    if (record->FileNameLength % sizeof(wchar_t) != 0 ||
        record->FileNameLength > capacity * sizeof(wchar_t)) {
        throw Failure::unavailable;
    }
    const std::wstring_view path(record->FileName, record->FileNameLength / sizeof(wchar_t));
    return std::wstring(path.substr(path.find_last_of(L'\\') + 1));
}

Handle volume_root(wchar_t drive_letter) {
    const wchar_t drive[] = {drive_letter, L':', L'\0'};
    const wchar_t mount[] = {drive_letter, L':', L'\\', L'\0'};
    wchar_t device[1024]{};
    constexpr std::wstring_view prefix = L"\\Device\\HarddiskVolume";
    if (GetDriveTypeW(mount) != DRIVE_FIXED || !QueryDosDeviceW(drive, device, std::size(device))) {
        throw Failure::unsupported_storage;
    }
    const std::wstring_view target(device);
    if (!starts_with(target, prefix) || target.size() == prefix.size() ||
        !std::ranges::all_of(target.substr(prefix.size()), [](wchar_t ch) { return ch >= L'0' && ch <= L'9'; })) {
        throw Failure::unsupported_storage;
    }
    wchar_t volume[MAX_PATH]{};
    if (!GetVolumeNameForVolumeMountPointW(mount, volume, std::size(volume))) {
        throw Failure::unsupported_storage;
    }
    const HANDLE raw = CreateFileW(volume, FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                   FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) throw Failure::unavailable;
    Handle handle(raw);
    wchar_t filesystem[32]{};
    if (!GetVolumeInformationByHandleW(raw, nullptr, 0, nullptr, nullptr, nullptr,
                                       filesystem, std::size(filesystem)) || !equal(filesystem, L"NTFS")) {
        throw Failure::unsupported_storage;
    }
    return handle;
}

Object open_relative(const Object& parent, std::wstring_view leaf, PrivateObjects private_objects,
                     bool allow_staging) {
    if (!parent.directory || !valid_leaf(leaf, allow_staging)) throw Failure::invalid_path;
    policy_for(parent.identity, private_objects);

    // Use the documented numeric class so this builds with SDKs that lack the
    // enum spelling for FILE_CASE_SENSITIVE_INFO.
    const auto case_flags = information<ULONG>(parent.handle.get(), static_cast<FILE_INFO_BY_HANDLE_CLASS>(23));
    const bool ignore_case = (case_flags & 1) == 0;
    const auto length = static_cast<USHORT>(leaf.size() * sizeof(wchar_t));
    UNICODE_STRING name{length, length, const_cast<wchar_t*>(leaf.data())};
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = parent.handle.get();
    attributes.ObjectName = &name;
    attributes.Attributes = ignore_case ? OBJ_CASE_INSENSITIVE : 0;

    using OpenFile = NTSTATUS (NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
    static const auto open_file = std::bit_cast<OpenFile>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtOpenFile"));
    if (!open_file) throw Failure::unavailable;
    HANDLE raw = INVALID_HANDLE_VALUE;
    IO_STATUS_BLOCK status{};
    // The open addresses precisely one relative leaf and never follows a redirect.
    constexpr ULONG open_reparse_point = 0x00200000;
    constexpr ULONG synchronous = 0x00000020;
    const auto result = open_file(&raw, SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA,
                                  &attributes, &status, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  open_reparse_point | synchronous);
    if (result < 0) throw Failure::unavailable;
    auto object = inspect(Handle(raw), private_objects);
    object.name = actual_leaf(raw);
    if (object.identity.volume != parent.identity.volume || !valid_leaf(object.name, allow_staging) ||
        !equal(object.name, leaf, ignore_case)) {
        throw Failure::invalid_path;
    }
    return object;
}

std::vector<Object> walk_path(std::wstring_view path, PrivateObjects private_objects,
                              bool inspecting_private_path) {
    if (path.size() < 3 || path[1] != L':' || path[2] != L'\\' ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z'))) {
        throw Failure::invalid_path;
    }
    std::vector<Object> chain;
    auto volume = inspect(volume_root(path[0]), private_objects);
    if (!volume.directory) throw Failure::invalid_path;
    volume.policy = DirectoryPolicy::browse_only;
    chain.push_back(std::move(volume));
    path.remove_prefix(3);
    while (!path.empty()) {
        const auto separator = path.find(L'\\');
        const bool last = separator == std::wstring_view::npos;
        auto child = open_relative(chain.back(), path.substr(0, separator), private_objects,
                                   inspecting_private_path && last);
        if (!child.directory && (!inspecting_private_path || !last ||
                                 equal(child.name, L".switchboard-staging"))) {
            throw Failure::invalid_path;
        }
        chain.push_back(std::move(child));
        if (last) break;
        path.remove_prefix(separator + 1);
        if (path.empty()) throw Failure::invalid_path;
    }
    return chain;
}

}

std::vector<Object> inspect_private_path(std::wstring_view path) {
    return walk_path(path, {}, true);
}

Directory open_directory(std::wstring_view path, PrivateObjects private_objects) {
    return {walk_path(path, private_objects, false)};
}

Object open_child(const Object& parent, std::wstring_view leaf, PrivateObjects private_objects) {
    return open_relative(parent, leaf, private_objects, false);
}

std::vector<DirectoryEntry> list_directories(const Object& parent, PrivateObjects private_objects,
                                             std::size_t budget) {
    if (!parent.directory) throw Failure::invalid_path;
    policy_for(parent.identity, private_objects);
    if (budget == 0 || budget > max_listing_records) throw Failure::listing_limit;
    std::vector<DirectoryEntry> children;
    alignas(FILE_ID_BOTH_DIR_INFO) std::array<std::byte, 65536> buffer{};
    auto query = FileIdBothDirectoryRestartInfo;
    for (;;) {
        if (!GetFileInformationByHandleEx(parent.handle.get(), query, buffer.data(),
                                          static_cast<DWORD>(buffer.size()))) {
            if (GetLastError() == ERROR_NO_MORE_FILES) return children;
            throw Failure::unavailable;
        }
        query = FileIdBothDirectoryInfo;
        std::size_t offset = 0;
        for (;;) {
            if (budget == 0) throw Failure::listing_limit;
            --budget;
            constexpr auto header = offsetof(FILE_ID_BOTH_DIR_INFO, FileName);
            if (buffer.size() - offset < header) throw Failure::unavailable;
            const auto* entry = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(buffer.data() + offset);
            const auto remaining = buffer.size() - offset;
            const auto record_size = entry->NextEntryOffset ? entry->NextEntryOffset : remaining;
            if (record_size < header || record_size > remaining ||
                entry->NextEntryOffset % alignof(FILE_ID_BOTH_DIR_INFO) ||
                entry->FileNameLength > record_size - header || entry->FileNameLength % sizeof(wchar_t)) {
                throw Failure::unavailable;
            }
            if (entry->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                const std::wstring_view leaf(entry->FileName, entry->FileNameLength / sizeof(wchar_t));
                try {
                    auto child = open_child(parent, leaf, private_objects);
                    if (child.directory) children.push_back({std::move(child.name), child.policy});
                } catch (Failure) {
                    // Omit branches whose identity or eligibility could not be proved.
                }
            }
            if (!entry->NextEntryOffset) break;
            offset += entry->NextEntryOffset;
        }
    }
}

Directory bind_directory(std::wstring_view path, std::span<const Identity> observed,
                         PrivateObjects private_objects) {
    auto directory = open_directory(path, private_objects);
    if (directory.leaf().policy != DirectoryPolicy::eligible) throw Failure::invalid_path;
    if (!std::ranges::equal(directory.chain, observed, {}, &Object::identity)) {
        throw Failure::changed_identity;
    }
    return directory;
}

}

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "containment.h"
#include <aclapi.h>
#include <sddl.h>
#include <winternl.h>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstring>
#include <memory>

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

Identity inspect_identity(HANDLE handle, bool& directory) {
    const auto tag = information<FILE_ATTRIBUTE_TAG_INFO>(handle, FileAttributeTagInfo);
    if (GetFileType(handle) != FILE_TYPE_DISK ||
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        throw Failure::invalid_path;
    }
    const auto standard = information<FILE_STANDARD_INFO>(handle, FileStandardInfo);
    if (standard.DeletePending || (!standard.Directory && standard.NumberOfLinks != 1)) {
        throw Failure::invalid_path;
    }
    const auto id = information<FILE_ID_INFO>(handle, FileIdInfo);
    const auto basic = information<FILE_BASIC_INFO>(handle, FileBasicInfo);
    Identity identity{id.VolumeSerialNumber, {}, static_cast<std::uint64_t>(basic.CreationTime.QuadPart)};
    std::ranges::copy(id.FileId.Identifier, identity.file.begin());
    directory = standard.Directory != FALSE;
    return identity;
}

Object inspect(Handle handle, PrivateObjects private_objects) {
    bool directory;
    const auto identity = inspect_identity(handle.get(), directory);
    return {std::move(handle), identity, {}, directory, policy_for(identity, private_objects)};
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
                     bool allow_staging, ACCESS_MASK access = FILE_READ_DATA,
                     ULONG sharing = FILE_SHARE_READ | FILE_SHARE_WRITE) {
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
    const auto result = open_file(&raw, SYNCHRONIZE | FILE_READ_ATTRIBUTES | access,
                                  &attributes, &status, sharing,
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

struct LocalFreeDeleter {
    void operator()(void* value) const noexcept { LocalFree(value); }
};
using Security = std::unique_ptr<void, LocalFreeDeleter>;

Security descriptor(std::wstring_view sddl) {
    PSECURITY_DESCRIPTOR raw = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(std::wstring(sddl).c_str(),
            SDDL_REVISION_1, &raw, nullptr)) throw Failure::unavailable;
    return Security(raw);
}

Security permissions(HANDLE file) {
    PSECURITY_DESCRIPTOR raw = nullptr;
    if (GetSecurityInfo(file, SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &raw) != ERROR_SUCCESS) throw Failure::unavailable;
    return Security(raw);
}

PSID owner(const Security& security) {
    PSID sid;
    BOOL defaulted;
    if (!GetSecurityDescriptorOwner(security.get(), &sid, &defaulted) || !sid) throw Failure::unavailable;
    return sid;
}

PACL acl(const Security& security, bool label = false) {
    PACL result;
    BOOL present, defaulted;
    const auto read = label ? GetSecurityDescriptorSacl : GetSecurityDescriptorDacl;
    if (!read(security.get(), &present, &result, &defaulted)) throw Failure::unavailable;
    return present ? result : nullptr;
}

bool same_acl(PACL first, PACL second) {
    if (!first || !second) return first == second;
    return first->AclSize == second->AclSize && std::memcmp(first, second, first->AclSize) == 0;
}

bool is_protected(const Security& security) {
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision;
    if (!GetSecurityDescriptorControl(security.get(), &control, &revision)) throw Failure::unavailable;
    return (control & SE_DACL_PROTECTED) != 0;
}

std::wstring service_sid() {
    HANDLE raw;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) throw Failure::unavailable;
    const Handle token(raw);
    DWORD needed = 0;
    GetTokenInformation(raw, TokenUser, nullptr, 0, &needed);
    if (!needed) throw Failure::unavailable;
    std::vector<std::byte> value(needed);
    if (!GetTokenInformation(raw, TokenUser, value.data(), needed, &needed)) throw Failure::unavailable;
    LPWSTR text;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(value.data())->User.Sid, &text)) {
        throw Failure::unavailable;
    }
    const Security cleanup(text);
    return text;
}

Handle create_stage(const Object& stage_directory, std::wstring_view name, const Security& security) {
    using CreateFile = NTSTATUS (NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    static const auto create = std::bit_cast<CreateFile>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (!create || !valid_leaf(name, false)) throw Failure::unavailable;
    const auto size = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    UNICODE_STRING leaf{size, size, const_cast<wchar_t*>(name.data())};
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = stage_directory.handle.get();
    attributes.ObjectName = &leaf;
    attributes.SecurityDescriptor = security.get();
    attributes.Attributes = OBJ_CASE_INSENSITIVE;
    HANDLE raw = INVALID_HANDLE_VALUE;
    IO_STATUS_BLOCK status{};
    constexpr ULONG create_new = 2;
    constexpr ULONG no_follow_sync_write_through_file = 0x00200062;
    if (create(&raw, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
               FILE_WRITE_DATA | READ_CONTROL | WRITE_DAC, &attributes,
               &status, nullptr, FILE_ATTRIBUTE_NORMAL, 0, create_new, no_follow_sync_write_through_file, nullptr, 0) < 0) {
        throw Failure::unavailable;
    }
    return Handle(raw);
}

void rename_file(HANDLE stage, HANDLE parent, std::wstring_view leaf, ULONG flags) {
    using SetInformation = NTSTATUS (NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
    static const auto set_information =
        std::bit_cast<SetInformation>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationFile"));
    if (!set_information) throw Failure::unavailable;
    constexpr auto header = offsetof(FILE_RENAME_INFO, FileName);
    const auto length = leaf.size() * sizeof(wchar_t);
    alignas(FILE_RENAME_INFO) std::array<std::byte, header + 255 * sizeof(wchar_t)> buffer{};
    auto* info = reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
    info->Flags = flags;
    info->RootDirectory = parent;
    info->FileNameLength = static_cast<DWORD>(length);
    std::memcpy(info->FileName, leaf.data(), length);
    IO_STATUS_BLOCK status{};
    constexpr ULONG rename_ex = 65;
    const auto size = static_cast<ULONG>(std::max(sizeof(FILE_RENAME_INFO), header + length));
    if (set_information(stage, &status, info, size, rename_ex) < 0) {
        throw Failure::unavailable;
    }
}

struct PublicationRecord {
    std::uint64_t version;
    Identity root;
    Identity staging;
    Identity original;
    Identity staged;
    wchar_t name[256];
};
static_assert(sizeof(Identity) == 32 && sizeof(PublicationRecord) == 648);

Object verified_staging(const Object& parent, const Security& expected) {
    auto staging = open_relative(parent, L".switchboard-staging", {}, true, FILE_ADD_FILE | READ_CONTROL);
    if (!staging.directory) throw Failure::invalid_path;
    const auto security = permissions(staging.handle.get());
    if (!EqualSid(owner(expected), owner(security)) || !is_protected(security) ||
        !same_acl(acl(expected), acl(security))) throw Failure::unavailable;
    return staging;
}

void write_record(HANDLE handle, const PublicationRecord& record) {
    DWORD written = 0;
    if (!WriteFile(handle, &record, sizeof(record), &written, nullptr) ||
        written != sizeof(record) || !FlushFileBuffers(handle)) throw Failure::unavailable;
}

PublicationRecord read_record(const Object& staging, std::wstring_view name) {
    const auto evidence = open_relative(staging, name, {}, false, FILE_READ_DATA | READ_CONTROL);
    const auto security = permissions(evidence.handle.get());
    const auto sid = service_sid();
    const auto expected = descriptor(L"O:" + sid + L"D:P(A;;FA;;;" + sid + L")");
    if (evidence.directory || !EqualSid(owner(expected), owner(security)) ||
        !is_protected(security) || !same_acl(acl(expected), acl(security))) throw Failure::unavailable;
    PublicationRecord record{};
    LARGE_INTEGER size;
    DWORD count = 0;
    if (!GetFileSizeEx(evidence.handle.get(), &size) || size.QuadPart != sizeof(record) ||
        !ReadFile(evidence.handle.get(), &record, sizeof(record), &count, nullptr) ||
        count != sizeof(record) || record.version != 1) throw Failure::unavailable;
    return record;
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

void publish_replacement(const Directory& destination, std::wstring_view name,
                         std::wstring_view publication_id, std::span<const std::byte> bytes,
                         PrivateObjects private_objects) {
    if (destination.chain.size() < 2 || !valid_leaf(name, false) || bytes.size() > 1024 * 1024) {
        throw Failure::invalid_path;
    }
    const auto& original = destination.leaf();
    const auto& ancestor = destination.chain[destination.chain.size() - 2];
    auto parent = open_relative(ancestor, original.name, private_objects, false, FILE_ADD_FILE);
    if (parent.identity != original.identity || parent.policy != DirectoryPolicy::eligible) {
        throw Failure::changed_identity;
    }
    const auto sid = service_sid();
    const auto expected = descriptor(L"O:" + sid + L"D:P(A;OICI;FA;;;" + sid + L")");
    auto staging = verified_staging(parent, expected);

    constexpr ULONG share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    constexpr ACCESS_MASK access = FILE_WRITE_DATA | READ_CONTROL;
    auto target = open_relative(parent, name, private_objects, false, access, share);
    const auto target_security = permissions(target.handle.get());
    if (target.directory || !EqualSid(owner(expected), owner(target_security)) ||
        !is_protected(target_security) || !acl(target_security)) throw Failure::unavailable;

    const auto private_file = descriptor(L"O:" + sid + L"D:P(A;;FA;;;" + sid + L")");
    const std::wstring id(publication_id);
    // Reserve the ID exclusively before touching a stage. Never overwrite or
    // delete the record here, even if a duplicate reaches the worker.
    auto evidence = [&] {
        try {
            return create_stage(staging, L"evidence-" + id, private_file);
        } catch (Failure) {
            throw PublicationUncertain{};
        }
    }();
    auto stage = create_stage(staging, L"stage-" + id, private_file);
    bool recorded = false;
    try {
        DWORD written = 0;
        if (!WriteFile(stage.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) ||
            written != bytes.size() || !FlushFileBuffers(stage.get())) throw Failure::unavailable;
        const auto stage_security = permissions(stage.get());
        if (!EqualSid(owner(expected), owner(stage_security)) ||
            !same_acl(acl(target_security, true), acl(stage_security, true)) ||
            SetSecurityInfo(stage.get(), SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            nullptr, nullptr, acl(target_security), nullptr) != ERROR_SUCCESS) {
            throw Failure::unavailable;
        }
        const auto after = permissions(stage.get());
        if (!is_protected(after) || !same_acl(acl(target_security), acl(after)) ||
            !FlushFileBuffers(stage.get())) throw Failure::unavailable;
        auto current = open_relative(parent, name, private_objects, false, access, share);
        const auto current_security = permissions(current.handle.get());
        if (current.identity != target.identity || !EqualSid(owner(current_security), owner(target_security)) ||
            !is_protected(current_security) || !same_acl(acl(current_security), acl(target_security)) ||
            !same_acl(acl(current_security, true), acl(target_security, true))) throw Failure::changed_identity;
        // NTFS replacement can carry the old name's creation time through
        // tunneling. Set it before capturing the staged identity.
        const FILETIME created{static_cast<DWORD>(current.identity.created),
                               static_cast<DWORD>(current.identity.created >> 32)};
        if (!SetFileTime(stage.get(), &created, nullptr, nullptr) ||
            !FlushFileBuffers(stage.get())) throw Failure::unavailable;
        bool directory;
        const auto staged = inspect_identity(stage.get(), directory);
        if (directory || staged.volume != parent.identity.volume) throw Failure::unavailable;
        PublicationRecord record{1, original.identity, staging.identity, current.identity, staged, {}};
        std::ranges::copy(current.name, record.name);
        write_record(evidence.get(), record);
        recorded = true;
        // The atomic NTFS rename is the externally visible publication boundary.
        rename_file(stage.get(), parent.handle.get(), current.name,
                    FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS);
        if (!FlushFileBuffers(stage.get())) throw PublicationUncertain{};
    } catch (...) {
        if (recorded) throw PublicationUncertain{};
        FILE_DISPOSITION_INFO remove{TRUE};
        SetFileInformationByHandle(stage.get(), FileDispositionInfo, &remove, sizeof(remove));
        throw;
    }
}

PublicationOutcome reconcile_replacement(const Directory& destination, std::wstring_view publication_id,
                                         PrivateObjects private_objects) {
    try {
        const auto& parent = destination.leaf();
        const auto sid = service_sid();
        const auto expected = descriptor(L"O:" + sid + L"D:P(A;OICI;FA;;;" + sid + L")");
        const auto staging = verified_staging(parent, expected);
        const std::wstring id(publication_id);
        const auto record = read_record(staging, L"evidence-" + id);
        const auto end = std::ranges::find(record.name, L'\0');
        const std::wstring_view name(record.name, end);
        if (end == std::end(record.name) || !valid_leaf(name, false) || record.root != parent.identity ||
            record.staging != staging.identity || record.staged.volume != parent.identity.volume ||
            record.original.volume != parent.identity.volume || record.staged == record.original) {
            return PublicationOutcome::uncertain;
        }

        const auto fenced_name = L"fenced-" + id;
        try {
            auto fenced = open_relative(staging, fenced_name, {}, false);
            if (!fenced.directory && fenced.identity == record.staged) return PublicationOutcome::fenced;
            return PublicationOutcome::uncertain;
        } catch (Failure) {
            // An exclusive fence rename below also refuses an occupied name.
        }

        const auto target = open_child(parent, name, private_objects);
        if (target.directory) return PublicationOutcome::uncertain;
        if (target.identity == record.staged) return PublicationOutcome::completed;
        if (target.identity != record.original) return PublicationOutcome::uncertain;
        // The publisher holds its stage with no sharing. An exclusive reopen
        // proves this worker can fence the staged identity before reporting it.
        auto stage = open_relative(staging, L"stage-" + id, {}, false, DELETE | FILE_WRITE_DATA, 0);
        if (stage.directory || stage.identity != record.staged) return PublicationOutcome::uncertain;
        rename_file(stage.handle.get(), staging.handle.get(), fenced_name, 0);
        if (!FlushFileBuffers(stage.handle.get())) return PublicationOutcome::uncertain;
        return PublicationOutcome::fenced;
    } catch (Failure) {
        return PublicationOutcome::uncertain;
    }
}

}

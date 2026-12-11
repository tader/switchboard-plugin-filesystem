#pragma once

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace filesystem_windows {

enum class Failure { invalid_path, unavailable, unsupported_storage, changed_identity, listing_limit };
struct PublicationUncertain {};
enum class PublicationOutcome { completed, fenced, uncertain };

class Handle {
public:
    explicit Handle(HANDLE value) noexcept : value_(value) {}
    ~Handle() { if (value_ != INVALID_HANDLE_VALUE) CloseHandle(value_); }
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, INVALID_HANDLE_VALUE)) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;

    HANDLE get() const noexcept { return value_; }

private:
    HANDLE value_;
};

struct Identity {
    std::uint64_t volume;
    std::array<unsigned char, 16> file;
    std::uint64_t created;
    bool operator==(const Identity&) const = default;
};

enum class DirectoryPolicy { eligible, browse_only };

struct Object {
    Handle handle;
    Identity identity;
    std::wstring name;
    bool directory;
    DirectoryPolicy policy;
};

struct Directory {
    // Keep every ancestor pinned while resolving and using relative handles.
    std::vector<Object> chain;
    const Object& leaf() const noexcept { return chain.back(); }
};

// The caller supplies owner-private identities and their proven browse-only
// ancestors. Keep both sets in host-side state.
struct PrivateObjects {
    std::span<const Identity> hidden;
    std::span<const Identity> browse_only;
};

struct DirectoryEntry {
    std::wstring name;
    DirectoryPolicy policy;
    bool operator==(const DirectoryEntry&) const = default;
};

inline constexpr std::size_t max_listing_records = 4096;

// For service-configured exclusions only. The last object may be a file or
// the reserved staging directory. A failed inspection yields no partial chain.
std::vector<Object> inspect_private_path(std::wstring_view path);
Directory open_directory(std::wstring_view path, PrivateObjects private_objects);
Object open_child(const Object& parent, std::wstring_view leaf, PrivateObjects private_objects);
// Serialize listings on the same handle. Each call restarts its native cursor.
// The budget counts all scanned records, including omitted ones. Exceeding it
// returns listing_limit without exposing a partial result.
std::vector<DirectoryEntry> list_directories(const Object& parent, PrivateObjects private_objects,
                                             std::size_t budget = max_listing_records);

// Binding requires the entire observed chain and an eligible leaf.
Directory bind_directory(std::wstring_view path, std::span<const Identity> observed,
                         PrivateObjects private_objects);

// Replace a direct child with already-staged bytes. Only the final
// handle-relative rename changes the destination namespace.
void publish_replacement(const Directory& destination, std::wstring_view name,
                         std::wstring_view publication_id, std::span<const std::byte> bytes,
                         PrivateObjects private_objects);
PublicationOutcome reconcile_replacement(const Directory& destination, std::wstring_view publication_id,
                                         PrivateObjects private_objects);

}

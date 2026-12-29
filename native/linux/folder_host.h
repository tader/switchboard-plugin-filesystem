#ifndef SWITCHBOARD_LINUX_FOLDER_HOST_H
#define SWITCHBOARD_LINUX_FOLDER_HOST_H

#include "walker.h"

#include <dirent.h>
#include <sys/random.h>
#include <limits.h>
#include <strings.h>
#include <stdlib.h>

#include <algorithm>
#include <array>
#include <memory>
#include <optional>
#include <unordered_map>

namespace linux_folder {

class FolderUnavailable : public std::runtime_error {
public:
    FolderUnavailable() : std::runtime_error("Folder settings unavailable") {}
};

[[noreturn]] inline void unavailable() { throw FolderUnavailable(); }

inline std::string hex(const unsigned char* bytes, size_t count) {
    constexpr char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(count * 2);
    for (size_t i = 0; i < count; ++i) {
        output += digits[bytes[i] >> 4];
        output += digits[bytes[i] & 15];
    }
    return output;
}

inline std::string token() {
    std::array<unsigned char, 16> bytes{};
    if (::getrandom(bytes.data(), bytes.size(), 0) != static_cast<ssize_t>(bytes.size())) unavailable();
    return hex(bytes.data(), bytes.size());
}

inline std::string object_key(const Identity& identity) {
    return std::to_string(identity.major) + ":" + std::to_string(identity.minor) +
        ":" + std::to_string(identity.inode) + ":" + std::to_string(identity.birth_seconds) +
        ":" + std::to_string(identity.birth_nanos);
}

inline std::string boot_id() {
    std::ifstream source("/proc/sys/kernel/random/boot_id");
    std::string id;
    if (!(source >> id) || id.size() != 36 || id.find_first_not_of("0123456789abcdef-") != std::string::npos)
        unavailable();
    return id;
}

inline std::string stable_identity(const Identity& identity) {
    static const std::string boot = boot_id();
    // Mount IDs are kernel-instance identifiers. A different boot or mount
    // forces reselection instead of inheriting authority from recycled IDs.
    return boot + ":" + std::to_string(identity.unique_mount) + ":" + object_key(identity);
}

inline std::string_view object_part(std::string_view identity) {
    const auto delimiter = identity.find(':', 37);
    if (delimiter == std::string_view::npos) unavailable();
    return identity.substr(delimiter + 1);
}

inline bool reserved(const std::string& component) {
    return ::strcasecmp(component.c_str(), ".switchboard-staging") == 0;
}

inline std::vector<std::string> components(const std::string& path, bool private_inspection) {
    if (path.empty() || path.front() != '/' || path.size() >= PATH_MAX) unavailable();
    std::vector<std::string> parts;
    for (size_t start = 1; start < path.size();) {
        const auto end = path.find('/', start);
        auto part = path.substr(start, end - start);
        if (part.empty() || part == "." || part == ".." || (!private_inspection && reserved(part))
            || parts.size() >= 128) unavailable();
        parts.push_back(std::move(part));
        if (end == std::string::npos) break;
        start = end + 1;
    }
    if (path.size() > 1 && path.back() == '/') unavailable();
    return parts;
}

struct Binding {
    std::string path;
    std::vector<std::string> chain;
    std::optional<std::string> publication_staging_identity{};
};

struct OpenFolder {
    Descriptor descriptor;
    Binding binding;
};

inline OpenFolder open_path(const std::string& path, bool private_inspection, size_t anchor_depth = 0) {
    components(path, private_inspection);
    auto observed = Walker({}).open_chain(path, !private_inspection);
    Binding binding{path, {}};
    for (size_t i = 0; i < observed.chain.size(); ++i) {
        const auto& identity = observed.chain[i];
        if (!private_inspection && i > anchor_depth && identity.unique_mount != observed.chain[i - 1].unique_mount) unavailable();
        binding.chain.push_back(stable_identity(identity));
    }
    return {std::move(observed.descriptor), std::move(binding)};
}

inline std::string leaf_name(const std::string& path) {
    return path == "/" ? path : path.substr(path.find_last_of('/') + 1);
}

struct Location {
    std::string token;
    std::optional<std::string> path;
    bool unavailable = false;
};

struct Child {
    std::string name;
    std::string location;
    bool selectable;
};

struct Page {
    std::string name;
    std::optional<std::string> path;
    std::optional<std::string> parent;
    std::optional<std::string> selection;
    std::optional<std::string> next_cursor;
    std::vector<Child> children;
};

struct Prepared {
    Binding binding;
    std::string pin;
};

class FolderHost {
    struct Observed {
        Binding binding;
        std::string parent;
        bool selection = false;
    };

    struct Listed {
        std::string name;
        std::string identity;
        bool selectable;
        size_t root_index = 0;
    };

    struct Cursor {
        std::string location;
        std::shared_ptr<const std::vector<Listed>> entries;
        size_t offset;
    };

    struct Draft {
        std::unordered_map<std::string, Observed> locations;
        std::unordered_map<std::string, Cursor> cursors;
        std::unordered_map<std::string, Descriptor> pins;
    };

    static constexpr size_t max_handles = 4096;
    static constexpr size_t page_size = 48;
    std::vector<Binding> roots_;
    std::vector<Binding> private_;
    std::unordered_map<std::string, Draft> drafts_;
    bool closed_ = false;

    bool hidden(const Binding& binding) const {
        return std::any_of(private_.begin(), private_.end(), [&](const auto& entry) {
            return std::ranges::any_of(binding.chain, [&](const auto& observed) {
                return object_part(observed) == object_part(entry.chain.back());
            });
        });
    }

    bool selectable(const Binding& binding) const {
        if (hidden(binding)) return false;
        return std::none_of(private_.begin(), private_.end(), [&](const auto& entry) {
            return std::ranges::any_of(entry.chain, [&](const auto& ancestor) {
                return object_part(ancestor) == object_part(binding.chain.back());
            });
        });
    }

    void validate_policy() const {
        for (const auto& entry : private_) {
            if (open_path(entry.path, true).binding.chain != entry.chain) unavailable();
        }
    }

    static bool below(const std::string& path, const std::string& root) {
        return path == root || root == "/" ||
            (path.size() > root.size() && path.compare(0, root.size(), root) == 0 && path[root.size()] == '/');
    }

    OpenFolder reopen(const Binding& binding) const {
        const Binding* root = nullptr;
        for (const auto& candidate : roots_) {
            if (below(binding.path, candidate.path) && (!root || candidate.path.size() > root->path.size()))
                root = &candidate;
        }
        if (!root) unavailable();
        auto folder = open_path(binding.path, false, root->chain.size() - 1);
        if (folder.binding.chain != binding.chain ||
            !std::equal(root->chain.begin(), root->chain.end(), folder.binding.chain.begin()) ||
            hidden(folder.binding)) unavailable();
        return folder;
    }

    std::string observe(Draft& draft, Binding binding, std::string parent, bool selection = false) const {
        size_t total = 0;
        for (const auto& entry : drafts_) total += entry.second.locations.size();
        if (draft.locations.size() >= max_handles || total >= max_handles * 4) unavailable();
        auto id = token();
        draft.locations.emplace(id, Observed{std::move(binding), std::move(parent), selection});
        return id;
    }

    std::vector<Listed> list(const OpenFolder& folder) const {
        Descriptor listing(::openat(folder.descriptor.get(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        const int stream_fd = ::dup(listing.get());
        if (stream_fd < 0) unavailable();
        DIR* stream = ::fdopendir(stream_fd);
        if (!stream) { ::close(stream_fd); unavailable(); }
        const auto close_stream = [](DIR* value) { ::closedir(value); };
        std::unique_ptr<DIR, decltype(close_stream)> entries(stream, close_stream);
        std::vector<Listed> result;
        const auto parent = inspect(folder.descriptor);
        const Walker walker({});
        for (size_t visited = 0; ; ++visited) {
            errno = 0;
            const auto* entry = ::readdir(entries.get());
            if (!entry) {
                if (errno) unavailable();
                break;
            }
            if (visited >= 4096) unavailable();
            const std::string name(entry->d_name);
            if (name == "." || name == ".." || reserved(name) ||
                (entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN)) continue;
            try {
                auto child = walker.child_directory(folder.descriptor, name);
                const auto identity = inspect(child);
                if (parent.unique_mount != identity.unique_mount) continue;
                auto binding = folder.binding;
                binding.chain.push_back(stable_identity(identity));
                if (!hidden(binding)) result.push_back({name, binding.chain.back(), selectable(binding)});
            } catch (const std::system_error& error) {
                const auto code = error.code().value();
                if (code != ENOENT && code != ELOOP && code != ENOTDIR && code != EACCES && code != ENOTSUP
                    && code != EXDEV) throw;
            }
        }
        std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
        return result;
    }

public:
    FolderHost(const std::vector<std::string>& roots, const std::vector<std::string>& private_paths) {
        if (roots.empty() || private_paths.empty()) unavailable();
        for (const auto& path : private_paths) private_.push_back(open_path(path, true).binding);
        for (const auto& path : roots) {
            try {
                auto root = open_path(path, false, components(path, false).size()).binding;
                if (!hidden(root)) roots_.push_back(std::move(root));
            } catch (const FolderUnavailable&) {
                continue;
            } catch (const std::system_error&) {
                continue;
            }
        }
    }

    OpenFolder publication_root(const Binding& binding) const {
        if (closed_) unavailable();
        validate_policy();
        auto folder = reopen(binding);
        if (!selectable(folder.binding)) unavailable();
        return folder;
    }

    OpenFolder publication_staging(const std::string& path) const {
        if (closed_) unavailable();
        validate_policy();
        const auto approved = std::ranges::find_if(private_, [&](const auto& entry) { return entry.path == path; });
        if (approved == private_.end()) unavailable();
        auto stage = open_path(path, true);
        if (stage.binding.chain != approved->chain) unavailable();
        struct stat status {};
        if (::fstat(stage.descriptor.get(), &status) < 0 || !S_ISDIR(status.st_mode) ||
            status.st_uid != ::geteuid() || (status.st_mode & 07777) != 0700) unavailable();
        return stage;
    }

    Location open(const std::string& key, const std::optional<Binding>& current) {
        if (closed_ || drafts_.size() >= 128 || drafts_.count(key)) unavailable();
        validate_policy();
        Location location{token(), {}, false};
        Draft draft;
        draft.locations.emplace(location.token, Observed{{"", {}}, "", false});
        if (current) {
            try { location.path = reopen(*current).binding.path; }
            catch (const std::exception&) { location.unavailable = true; }
        }
        drafts_.emplace(key, std::move(draft));
        return location;
    }

    struct NoBrowseHook { void operator()() const {} };

    template <typename BeforeRelease = NoBrowseHook>
    Page browse(const std::string& key, const std::string& location, const std::optional<std::string>& cursor,
                BeforeRelease before_release = {}) {
        validate_policy();
        auto& draft = drafts_.at(key);
        const auto observed = draft.locations.at(location);
        if (observed.selection) unavailable();
        Page page{};
        std::optional<OpenFolder> folder;
        if (observed.binding.path.empty()) {
            page.name = "Locations";
        } else {
            folder.emplace(reopen(observed.binding));
            page.name = leaf_name(folder->binding.path);
            page.path = folder->binding.path;
            page.parent = observed.parent;
        }
        std::shared_ptr<const std::vector<Listed>> listed;
        size_t offset = 0;
        if (cursor) {
            const auto& snapshot = draft.cursors.at(*cursor);
            if (snapshot.location != location) unavailable();
            listed = snapshot.entries;
            offset = snapshot.offset;
        } else if (folder) {
            listed = std::make_shared<const std::vector<Listed>>(list(*folder));
        } else {
            std::vector<Listed> roots;
            for (size_t i = 0; i < roots_.size(); ++i) {
                try {
                    const auto root = reopen(roots_[i]).binding;
                    roots.push_back({leaf_name(root.path), "", selectable(root), i});
                } catch (const FolderUnavailable&) {
                    continue;
                } catch (const std::system_error&) {
                    continue;
                }
            }
            listed = std::make_shared<const std::vector<Listed>>(std::move(roots));
        }
        const auto end = std::min(offset + page_size, listed->size());
        before_release();
        try {
            if (folder && selectable(folder->binding)) page.selection = observe(draft, folder->binding, "", true);
            for (size_t index = offset; index < end; ++index) {
                const auto& child = (*listed)[index];
                auto binding = folder ? folder->binding : roots_[child.root_index];
                if (folder) {
                    if (binding.path != "/") binding.path += '/';
                    binding.path += child.name;
                    binding.chain.push_back(child.identity);
                } else {
                    try { reopen(binding); }
                    catch (const FolderUnavailable&) { continue; }
                    catch (const std::system_error&) { continue; }
                }
                page.children.push_back({child.name, observe(draft, std::move(binding), location), child.selectable});
            }
            if (end < listed->size()) {
                if (draft.cursors.size() >= 16) unavailable();
                page.next_cursor = token();
                draft.cursors.emplace(*page.next_cursor, Cursor{location, std::move(listed), end});
            }
            validate_policy();
            if (folder) reopen(observed.binding);
        } catch (...) {
            if (page.selection) draft.locations.erase(*page.selection);
            for (const auto& child : page.children) draft.locations.erase(child.location);
            if (page.next_cursor) draft.cursors.erase(*page.next_cursor);
            throw;
        }
        return page;
    }

    Prepared prepare(const std::string& key, const std::optional<std::string>& selection,
                     const std::optional<Binding>& current, bool allow_write) {
        validate_policy();
        auto& draft = drafts_.at(key);
        if (selection.has_value() == current.has_value() || draft.pins.size() >= 32) unavailable();
        if (selection && !draft.locations.at(*selection).selection) unavailable();
        const auto& binding = selection ? draft.locations.at(*selection).binding : *current;
        auto folder = reopen(binding);
        if (allow_write || !selectable(folder.binding) ||
            ::faccessat(folder.descriptor.get(), ".", R_OK | X_OK, AT_EACCESS) < 0) unavailable();
        auto id = token();
        draft.pins.emplace(id, std::move(folder.descriptor));
        return {std::move(folder.binding), id};
    }

    void release(const std::string& key, const std::string& pin) {
        if (auto draft = drafts_.find(key); draft != drafts_.end()) draft->second.pins.erase(pin);
    }

    void close_draft(const std::string& key) { drafts_.erase(key); }

    void close() {
        drafts_.clear();
        closed_ = true;
    }
};

}
#endif

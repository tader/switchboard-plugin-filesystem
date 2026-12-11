#include "containment.h"

#include <bcrypt.h>
#include <node_api.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <stdexcept>
#include <unordered_map>

namespace {

using namespace filesystem_windows;
constexpr std::size_t max_handles = 4096;
constexpr std::uint32_t max_configured_paths = 128;
constexpr std::size_t max_drafts = 32;
constexpr std::size_t max_chain = 256;
constexpr std::size_t max_draft_pins = 4;
constexpr std::wstring_view hex = L"0123456789abcdef";

struct WriteUnavailable {};

void check(napi_status status) {
    if (status != napi_ok) throw std::runtime_error("Node-API call failed");
}

napi_value object(napi_env env) {
    napi_value value;
    check(napi_create_object(env, &value));
    return value;
}

napi_value property(napi_env env, napi_value value, const char* name) {
    napi_value result;
    check(napi_get_named_property(env, value, name, &result));
    return result;
}

bool undefined(napi_env env, napi_value value) {
    napi_valuetype type;
    check(napi_typeof(env, value, &type));
    return type == napi_undefined;
}

void set(napi_env env, napi_value target, const char* name, napi_value value) {
    check(napi_set_named_property(env, target, name, value));
}

napi_value string(napi_env env, std::wstring_view text) {
    const std::u16string utf16(text.begin(), text.end());
    napi_value value;
    check(napi_create_string_utf16(env, utf16.data(), utf16.size(), &value));
    return value;
}

std::wstring text(napi_env env, napi_value value, std::size_t limit) {
    std::size_t size = 0;
    check(napi_get_value_string_utf16(env, value, nullptr, 0, &size));
    if (size == 0 || size > limit) throw Failure::invalid_path;
    std::u16string data(size + 1, u'\0');
    std::size_t copied = 0;
    check(napi_get_value_string_utf16(env, value, data.data(), data.size(), &copied));
    if (copied != size || std::find(data.begin(), data.begin() + size, u'\0') != data.begin() + size) {
        throw Failure::invalid_path;
    }
    return {data.begin(), data.begin() + size};
}

std::vector<std::wstring> paths(napi_env env, napi_value options, const char* key) {
    const auto value = property(env, options, key);
    std::uint32_t count = 0;
    check(napi_get_array_length(env, value, &count));
    if (count > max_configured_paths) throw Failure::listing_limit;
    std::vector<std::wstring> result;
    for (std::uint32_t i = 0; i < count; ++i) {
        napi_value path;
        check(napi_get_element(env, value, i, &path));
        result.push_back(text(env, path, 32767));
    }
    return result;
}

std::wstring new_token() {
    std::array<unsigned char, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) throw Failure::unavailable;
    std::wstring token;
    token.reserve(2 * random.size());
    for (const auto byte : random) {
        token.push_back(hex[byte >> 4]);
        token.push_back(hex[byte & 15]);
    }
    return token;
}

struct Location {
    std::wstring path;
    std::vector<Identity> observed;
    std::wstring parent;
};

struct Entry {
    std::wstring name;
    bool selectable;
    std::wstring token;
};

struct Binding {
    std::wstring path;
    std::vector<std::wstring> chain;
    bool operator==(const Binding&) const = default;
};

std::wstring encode_identity(const Identity& id) {
    std::wstring result;
    result.reserve(64);
    auto append = [&](std::uint64_t value, int width) {
        for (int shift = (width - 1) * 4; shift >= 0; shift -= 4) {
            result.push_back(hex[(value >> shift) & 15]);
        }
    };
    append(id.volume, 16);
    for (const auto byte : id.file) append(byte, 2);
    append(id.created, 16);
    return result;
}

Binding durable_binding(const std::wstring& path, const Directory& directory) {
    if (directory.chain.size() > max_chain) throw Failure::listing_limit;
    Binding result{path, {}};
    for (const auto& entry : directory.chain) result.chain.push_back(encode_identity(entry.identity));
    return result;
}

struct Draft {
    std::wstring top = new_token();
    std::optional<Binding> retained;
    std::unordered_map<std::wstring, Location> locations;
    std::unordered_map<std::wstring, Directory> pins;
};

struct Page {
    std::wstring name;
    std::wstring path;
    std::wstring parent;
    std::wstring selection;
    std::vector<Entry> children;
};

struct Opened {
    std::wstring token;
    std::wstring path;
    bool unavailable = false;
};

class Host {
public:
    Host(std::vector<std::wstring> roots, const std::vector<std::wstring>& private_paths) {
        for (const auto& path : private_paths) {
            auto chain = inspect_private_path(path);
            hidden_.push_back(chain.back().identity);
            for (std::size_t i = 0; i + 1 < chain.size(); ++i) {
                ancestors_.push_back(chain[i].identity);
            }
            private_pins_.push_back(std::move(chain));
        }
        for (auto& path : roots) {
            const auto directory = open_directory(path, policy());
            const auto& leaf = directory.leaf();
            auto name = leaf.name.empty() ? path.substr(0, 2) : leaf.name;
            roots_.push_back({std::move(name), {std::move(path), identities(directory), {}}});
        }
    }

    Opened open(const std::wstring& id, std::optional<Binding> retained) {
        if (drafts_.contains(id)) throw Failure::invalid_path;
        if (drafts_.size() >= max_drafts) throw Failure::listing_limit;
        Draft draft;
        Opened result{draft.top, {}};
        draft.retained = std::move(retained);
        if (draft.retained) {
            try {
                const auto directory = reopen(*draft.retained);
                result.path = draft.retained->path;
                result.token = insert_location(draft, {result.path, identities(directory), draft.top});
            } catch (Failure) {
                result.path.clear();
                result.unavailable = true;
            }
        }
        drafts_.emplace(id, std::move(draft));
        return result;
    }

    Page browse(const std::wstring& id, const std::wstring& token) {
        auto& draft = find_draft(id);
        if (token == draft.top) return browse_roots(draft);
        const auto location = find(draft, token);
        const auto directory = open_directory(location.path, policy());
        if (identities(directory) != location.observed) throw Failure::changed_identity;
        const auto listed = list_directories(directory.leaf(), policy());
        ensure_capacity(listed.size());
        const auto& leaf = directory.leaf();
        Page page{leaf.name.empty() ? location.path.substr(0, 2) : leaf.name, location.path,
                  location.parent, leaf.policy == DirectoryPolicy::eligible ? token : L"", {}};
        page.children.reserve(listed.size());
        try {
            for (const auto& entry : listed) {
                add_child(draft, location, token, leaf, entry, page.children);
            }
        } catch (...) {
            for (const auto& entry : page.children) erase_location(draft, entry.token);
            throw;
        }
        return page;
    }

    std::pair<Binding, std::wstring> prepare(const std::wstring& id, const std::wstring& selection,
                                             const std::optional<Binding>& retained, bool write) {
        auto& draft = find_draft(id);
        ensure_capacity(1);
        if (draft.pins.size() >= max_draft_pins) throw Failure::listing_limit;
        if (retained && draft.retained != retained) throw Failure::invalid_path;
        const auto* selected = retained ? nullptr : &find(draft, selection);
        auto bound = retained ? reopen(*retained) : bind_directory(selected->path, selected->observed, policy());
        // The Windows host only implements read containment. Keep write
        // requests closed until the native write and publication path exists.
        if (write) throw WriteUnavailable{};
        auto binding = durable_binding(retained ? retained->path : selected->path, bound);
        auto token = new_token();
        if (!draft.pins.try_emplace(token, std::move(bound)).second) {
            throw Failure::unavailable;
        }
        ++handles_;
        return {std::move(binding), std::move(token)};
    }

    void release(const std::wstring& id, const std::wstring& token) {
        const auto draft = drafts_.find(id);
        if (draft != drafts_.end()) handles_ -= draft->second.pins.erase(token);
    }

    void close_draft(const std::wstring& id) {
        const auto draft = drafts_.find(id);
        if (draft == drafts_.end()) return;
        handles_ -= draft->second.pins.size() + draft->second.locations.size();
        drafts_.erase(draft);
    }

    void replace(const Binding& binding, std::wstring_view name, const std::wstring& publication_id,
                 std::span<const std::byte> bytes) {
        if (publication_id.size() != 64 || publication_id.find_first_not_of(hex) != std::wstring::npos) {
            throw Failure::invalid_path;
        }
        const auto destination = reopen(binding);
        publish_replacement(destination, name, publication_id, bytes, policy());
    }

    PublicationOutcome reconcile(const Binding& binding, const std::wstring& publication_id) {
        if (publication_id.size() != 64 || publication_id.find_first_not_of(hex) != std::wstring::npos) {
            throw Failure::invalid_path;
        }
        try {
            return reconcile_replacement(reopen(binding), publication_id, policy());
        } catch (Failure) {
            return PublicationOutcome::uncertain;
        }
    }

private:
    struct Root {
        std::wstring name;
        Location location;
    };

    PrivateObjects policy() const { return {hidden_, ancestors_}; }

    static std::vector<Identity> identities(const Directory& directory) {
        if (directory.chain.size() > max_chain) throw Failure::listing_limit;
        std::vector<Identity> observed;
        observed.reserve(directory.chain.size());
        for (const auto& entry : directory.chain) observed.push_back(entry.identity);
        return observed;
    }

    void ensure_capacity(std::size_t count) const {
        if (count > max_handles - handles_) throw Failure::listing_limit;
    }

    Draft& find_draft(const std::wstring& id) {
        const auto found = drafts_.find(id);
        if (found == drafts_.end()) throw Failure::invalid_path;
        return found->second;
    }

    static const Location& find(const Draft& draft, const std::wstring& token) {
        const auto found = draft.locations.find(token);
        if (found == draft.locations.end()) throw Failure::invalid_path;
        return found->second;
    }

    std::wstring insert_location(Draft& draft, Location location) {
        ensure_capacity(1);
        auto token = new_token();
        if (token == draft.top || !draft.locations.try_emplace(token, std::move(location)).second) {
            throw Failure::unavailable;
        }
        ++handles_;
        return token;
    }

    void erase_location(Draft& draft, const std::wstring& token) {
        handles_ -= draft.locations.erase(token);
    }

    Directory reopen(const Binding& binding) const {
        auto directory = open_directory(binding.path, policy());
        if (durable_binding(binding.path, directory) != binding) throw Failure::changed_identity;
        const auto observed = identities(directory);
        const bool in_scope = std::ranges::any_of(roots_, [&](const Root& root) {
            const auto& prefix = root.location.observed;
            return prefix.size() <= observed.size() && std::equal(prefix.begin(), prefix.end(), observed.begin());
        });
        if (!in_scope || directory.leaf().policy != DirectoryPolicy::eligible) throw Failure::invalid_path;
        return directory;
    }

    Page browse_roots(Draft& draft) {
        Page page{L"Locations", {}, {}, {}, {}};
        page.children.reserve(roots_.size());
        try {
            for (const auto& root : roots_) {
                auto location = root.location;
                auto directory = open_directory(location.path, policy());
                if (identities(directory) != location.observed) throw Failure::changed_identity;
                location.parent = draft.top;
                page.children.push_back({root.name, directory.leaf().policy == DirectoryPolicy::eligible,
                                         insert_location(draft, std::move(location))});
            }
        } catch (...) {
            for (const auto& entry : page.children) erase_location(draft, entry.token);
            throw;
        }
        return page;
    }

    void add_child(Draft& draft, const Location& location, const std::wstring& token,
                   const Object& parent, const DirectoryEntry& entry,
                   std::vector<Entry>& output) {
        // Reopen before issuing a location, since enumeration supplied only a name and eligibility.
        auto child = open_child(parent, entry.name, policy());
        if (!child.directory) throw Failure::changed_identity;
        auto next = location;
        if (next.path.back() != L'\\') next.path.push_back(L'\\');
        next.path += child.name;
        if (next.observed.size() >= max_chain || next.path.size() > 32767) throw Failure::listing_limit;
        next.observed.push_back(child.identity);
        next.parent = token;
        output.push_back({std::move(child.name), child.policy == DirectoryPolicy::eligible,
                          insert_location(draft, std::move(next))});
    }

    std::vector<Identity> hidden_;
    std::vector<Identity> ancestors_;
    std::vector<std::vector<Object>> private_pins_;
    std::vector<Root> roots_;
    std::unordered_map<std::wstring, Draft> drafts_;
    std::size_t handles_ = 0;
};

napi_value entries(napi_env env, const std::vector<Entry>& values) {
    napi_value result;
    check(napi_create_array_with_length(env, values.size(), &result));
    for (std::uint32_t i = 0; i < values.size(); ++i) {
        const auto& entry = values[i];
        const auto value = object(env);
        napi_value selectable;
        check(napi_get_boolean(env, entry.selectable, &selectable));
        set(env, value, "name", string(env, entry.name));
        set(env, value, "selectable", selectable);
        set(env, value, "location", string(env, entry.token));
        check(napi_set_element(env, result, i, value));
    }
    return result;
}

std::optional<Binding> read_binding(napi_env env, napi_value value) {
    if (undefined(env, value)) return std::nullopt;
    double version;
    check(napi_get_value_double(env, property(env, value, "version"), &version));
    if (version != 1) throw Failure::invalid_path;
    const auto chain = property(env, value, "chain");
    std::uint32_t count;
    check(napi_get_array_length(env, chain, &count));
    if (count < 2 || count > max_chain) throw Failure::invalid_path;
    Binding result{text(env, property(env, value, "path"), 32767), {}};
    for (std::uint32_t i = 0; i < count; ++i) {
        napi_value encoded;
        check(napi_get_element(env, chain, i, &encoded));
        auto identity = text(env, encoded, 64);
        if (identity.size() != 64 || identity.find_first_not_of(hex) != std::wstring::npos) {
            throw Failure::invalid_path;
        }
        result.chain.push_back(std::move(identity));
    }
    return result;
}

napi_value binding_value(napi_env env, const Binding& binding) {
    auto result = object(env);
    napi_value version;
    napi_value chain;
    check(napi_create_uint32(env, 1, &version));
    check(napi_create_array_with_length(env, binding.chain.size(), &chain));
    for (std::uint32_t i = 0; i < binding.chain.size(); ++i) {
        check(napi_set_element(env, chain, i, string(env, binding.chain[i])));
    }
    set(env, result, "version", version);
    set(env, result, "path", string(env, binding.path));
    set(env, result, "chain", chain);
    return result;
}

struct State { std::unique_ptr<Host> host; };
constexpr napi_type_tag host_tag{0x7584b09f40f94442, 0x97e10b95979ee144};

template<typename Action>
napi_value report(napi_env env, Action action) noexcept {
    const char* message;
    try {
        return action();
    } catch (WriteUnavailable) {
        message = "write_unavailable";
    } catch (Failure failure) {
        switch (failure) {
        case Failure::invalid_path: message = "invalid_handle"; break;
        case Failure::changed_identity: message = "source_changed"; break;
        case Failure::listing_limit: message = "listing_limit"; break;
        default: message = "source_unavailable"; break;
        }
    } catch (...) {
        message = "native_host_unavailable";
    }
    napi_throw_error(env, message, message);
    return nullptr;
}

State& unwrap(napi_env env, napi_value self) {
    bool tagged = false;
    check(napi_check_object_type_tag(env, self, &host_tag, &tagged));
    if (!tagged) throw Failure::unavailable;
    void* data = nullptr;
    check(napi_unwrap(env, self, &data));
    if (!data) throw Failure::unavailable;
    return *static_cast<State*>(data);
}

napi_value invoke(napi_env env, napi_callback_info info) {
    return report(env, [&] {
        std::array<napi_value, 2> args{};
        std::size_t count = args.size();
        napi_value self;
        check(napi_get_cb_info(env, info, &count, args.data(), &self, nullptr));
        const auto& state = unwrap(env, self);
        if (count != args.size()) throw Failure::unavailable;
        const auto operation = text(env, args[0], 32);
        const auto input = args[1];
        auto host = [&]() -> Host& {
            if (!state.host) throw Failure::unavailable;
            return *state.host;
        };
        if (operation == L"publication.replace") {
            const auto binding = read_binding(env, property(env, input, "binding"));
            if (!binding) throw Failure::invalid_path;
            const auto name = text(env, property(env, input, "name"), 255);
            const auto publication_id = text(env, property(env, input, "publicationId"), 64);
            const auto data = property(env, input, "bytes");
            napi_typedarray_type type;
            std::size_t length, offset;
            napi_value backing;
            void* bytes;
            check(napi_get_typedarray_info(env, data, &type, &length, &bytes, &backing, &offset));
            if (type != napi_uint8_array || length > 1024 * 1024) throw Failure::invalid_path;
            const auto published = string(env, L"published");
            const auto rejected = string(env, L"rejected");
            const auto uncertain = string(env, L"uncertain");
            auto& current = host();
            try {
                current.replace(*binding, name, publication_id, {static_cast<const std::byte*>(bytes), length});
            } catch (PublicationUncertain) {
                return uncertain;
            } catch (Failure) {
                return rejected;
            }
            return published;
        }
        if (operation == L"publication.reconcile") {
            const auto binding = read_binding(env, property(env, input, "binding"));
            if (!binding) throw Failure::invalid_path;
            const auto id = text(env, property(env, input, "publicationId"), 64);
            switch (host().reconcile(*binding, id)) {
            case PublicationOutcome::completed: return string(env, L"completed");
            case PublicationOutcome::fenced: return string(env, L"fenced");
            case PublicationOutcome::uncertain: return string(env, L"uncertain");
            }
        }
        const auto draft = text(env, property(env, input, "draft"), 64);
        if (operation == L"folders.open") {
            auto binding = read_binding(env, property(env, input, "currentBinding"));
            const auto opened = host().open(draft, std::move(binding));
            const auto result = object(env);
            set(env, result, "location", string(env, opened.token));
            if (!opened.path.empty()) set(env, result, "path", string(env, opened.path));
            if (opened.unavailable) {
                napi_value value;
                check(napi_get_boolean(env, true, &value));
                set(env, result, "unavailable", value);
            }
            return result;
        }
        if (operation == L"folders.browse") {
            const auto token = text(env, property(env, input, "location"), 32);
            if (!undefined(env, property(env, input, "cursor"))) throw Failure::invalid_path;
            const auto page = host().browse(draft, token);
            const auto result = object(env);
            set(env, result, "name", string(env, page.name));
            if (!page.path.empty()) set(env, result, "path", string(env, page.path));
            if (!page.parent.empty()) set(env, result, "parent", string(env, page.parent));
            if (!page.selection.empty()) set(env, result, "selection", string(env, page.selection));
            set(env, result, "children", entries(env, page.children));
            return result;
        }
        if (operation == L"folders.prepare") {
            auto binding = read_binding(env, property(env, input, "currentBinding"));
            const auto selection = property(env, input, "selection");
            const bool has_selection = !undefined(env, selection);
            if (binding.has_value() == has_selection) throw Failure::invalid_path;
            const auto token = binding ? L"" : text(env, selection, 32);
            bool write;
            check(napi_get_value_bool(env, property(env, input, "allowWrite"), &write));
            const auto [saved, pin] = host().prepare(draft, token, binding, write);
            try {
                const auto result = object(env);
                set(env, result, "binding", binding_value(env, saved));
                set(env, result, "pin", string(env, pin));
                return result;
            } catch (...) {
                host().release(draft, pin);
                throw;
            }
        }
        if (operation == L"folders.release") {
            const auto token = text(env, property(env, input, "pin"), 32);
            host().release(draft, token);
        } else if (operation == L"folders.closeDraft") {
            host().close_draft(draft);
        } else {
            throw Failure::unavailable;
        }
        napi_value result;
        check(napi_get_undefined(env, &result));
        return result;
    });
}

napi_value close(napi_env env, napi_callback_info info) {
    return report(env, [&] {
        std::size_t count = 0;
        napi_value self;
        check(napi_get_cb_info(env, info, &count, nullptr, &self, nullptr));
        unwrap(env, self).host.reset();
        napi_value result;
        check(napi_get_undefined(env, &result));
        return result;
    });
}

napi_value create_host(napi_env env, napi_callback_info info) {
    return report(env, [&] {
        std::size_t count = 1;
        napi_value options;
        check(napi_get_cb_info(env, info, &count, &options, nullptr, nullptr));
        if (!count) throw Failure::unavailable;
        auto state = std::make_unique<State>();
        state->host = std::make_unique<Host>(paths(env, options, "roots"), paths(env, options, "privatePaths"));
        const auto result = object(env);
        check(napi_type_tag_object(env, result, &host_tag));
        const napi_property_descriptor methods[] = {
            {"invoke", nullptr, invoke, nullptr, nullptr, nullptr, napi_default, nullptr},
            {"close", nullptr, close, nullptr, nullptr, nullptr, napi_default, nullptr},
        };
        check(napi_define_properties(env, result, std::size(methods), methods));
        check(napi_wrap(env, result, state.get(),
                        [](napi_env, void* data, void*) { delete static_cast<State*>(data); },
                        nullptr, nullptr));
        state.release();
        return result;
    });
}

}

NAPI_MODULE_INIT() {
    return report(env, [&] {
        napi_value version;
        napi_value factory;
        check(napi_create_uint32(env, 1, &version));
        check(napi_create_function(env, "createHost", NAPI_AUTO_LENGTH, create_host, nullptr, &factory));
        set(env, exports, "protocolVersion", version);
        set(env, exports, "createHost", factory);
        return exports;
    });
}

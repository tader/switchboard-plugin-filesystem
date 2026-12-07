#include "containment.h"

#include <bcrypt.h>
#include <node_api.h>

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <unordered_map>

namespace {

using namespace filesystem_windows;
constexpr std::size_t max_handles = 4096;
constexpr std::uint32_t max_configured_paths = 128;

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
    constexpr std::wstring_view digits = L"0123456789abcdef";
    std::wstring token;
    token.reserve(2 * random.size());
    for (const auto byte : random) {
        token.push_back(digits[byte >> 4]);
        token.push_back(digits[byte & 15]);
    }
    return token;
}

struct Location {
    std::wstring path;
    std::vector<Identity> observed;
};

struct Entry {
    std::wstring name;
    bool selectable;
    std::wstring token;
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
            auto token = insert_location({std::move(path), identities(directory)});
            roots_.push_back({std::move(name), leaf.policy == DirectoryPolicy::eligible, std::move(token)});
        }
    }

    const std::vector<Entry>& roots() const { return roots_; }

    std::vector<Entry> browse(const std::wstring& token) {
        const auto location = find(token);
        const auto directory = open_directory(location.path, policy());
        if (identities(directory) != location.observed) throw Failure::changed_identity;
        const auto listed = list_directories(directory.leaf(), policy());
        ensure_capacity(listed.size());
        std::vector<Entry> output;
        output.reserve(listed.size());
        try {
            for (const auto& entry : listed) {
                add_child(location, directory.leaf(), entry, output);
            }
        } catch (...) {
            for (const auto& entry : output) locations_.erase(entry.token);
            throw;
        }
        return output;
    }

    std::wstring bind(const std::wstring& location) {
        ensure_capacity(1);
        const auto& selected = find(location);
        auto bound = bind_directory(selected.path, selected.observed, policy());
        auto token = new_token();
        if (locations_.contains(token) || !bindings_.try_emplace(token, std::move(bound)).second) {
            throw Failure::unavailable;
        }
        return token;
    }

    void release(const std::wstring& token) {
        if (std::ranges::any_of(roots_, [&](const Entry& root) { return root.token == token; })) return;
        locations_.erase(token);
        bindings_.erase(token);
    }

private:
    PrivateObjects policy() const { return {hidden_, ancestors_}; }

    static std::vector<Identity> identities(const Directory& directory) {
        std::vector<Identity> observed;
        observed.reserve(directory.chain.size());
        for (const auto& entry : directory.chain) observed.push_back(entry.identity);
        return observed;
    }

    void ensure_capacity(std::size_t count) const {
        if (count > max_handles - locations_.size() - bindings_.size()) throw Failure::listing_limit;
    }

    const Location& find(const std::wstring& token) const {
        const auto found = locations_.find(token);
        if (found == locations_.end()) throw Failure::invalid_path;
        return found->second;
    }

    std::wstring insert_location(Location location) {
        auto token = new_token();
        if (bindings_.contains(token) || !locations_.try_emplace(token, std::move(location)).second) {
            throw Failure::unavailable;
        }
        return token;
    }

    void add_child(const Location& location, const Object& parent, const DirectoryEntry& entry,
                   std::vector<Entry>& output) {
        // Reopen before issuing a location, since enumeration supplied only a name and eligibility.
        auto child = open_child(parent, entry.name, policy());
        if (!child.directory) throw Failure::changed_identity;
        auto next = location;
        if (next.path.back() != L'\\') next.path.push_back(L'\\');
        next.path += child.name;
        next.observed.push_back(child.identity);
        output.push_back({std::move(child.name), child.policy == DirectoryPolicy::eligible,
                          insert_location(std::move(next))});
    }

    std::vector<Identity> hidden_;
    std::vector<Identity> ancestors_;
    std::vector<std::vector<Object>> private_pins_;
    std::vector<Entry> roots_;
    std::unordered_map<std::wstring, Location> locations_;
    std::unordered_map<std::wstring, Directory> bindings_;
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

struct State { std::unique_ptr<Host> host; };
constexpr napi_type_tag host_tag{0x7584b09f40f94442, 0x97e10b95979ee144};

template<typename Action>
napi_value report(napi_env env, Action action) noexcept {
    const char* message;
    try {
        return action();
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
        std::wstring token;
        if (operation == L"browse" || operation == L"bind" || operation == L"release") {
            token = text(env, property(env, args[1], operation == L"release" ? "handle" : "location"), 32);
        }
        if (!state.host) throw Failure::unavailable;
        auto& host = *state.host;
        if (operation == L"roots") return entries(env, host.roots());
        if (operation == L"browse") {
            return entries(env, host.browse(token));
        }
        if (operation == L"bind") {
            const auto result = object(env);
            set(env, result, "binding", string(env, host.bind(token)));
            return result;
        }
        if (operation == L"release") {
            napi_value result;
            check(napi_get_undefined(env, &result));
            host.release(token);
            return result;
        }
        throw Failure::unavailable;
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

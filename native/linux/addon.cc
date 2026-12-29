#include "publication.h"

#include <node_api.h>

namespace {

using namespace linux_folder;

void check(napi_status status) {
    if (status != napi_ok) unavailable();
}

napi_value object(napi_env env) {
    napi_value value;
    check(napi_create_object(env, &value));
    return value;
}

napi_value get(napi_env env, napi_value object, const char* key) {
    napi_value value;
    check(napi_get_named_property(env, object, key, &value));
    return value;
}

bool present(napi_env env, napi_value value) {
    napi_valuetype type;
    check(napi_typeof(env, value, &type));
    return type != napi_undefined;
}

void set(napi_env env, napi_value object, const char* key, napi_value value) {
    check(napi_set_named_property(env, object, key, value));
}

napi_value string(napi_env env, const std::string& value) {
    napi_value result;
    check(napi_create_string_utf8(env, value.data(), value.size(), &result));
    return result;
}

napi_value flag(napi_env env, bool value) {
    napi_value result;
    check(napi_get_boolean(env, value, &result));
    return result;
}

napi_value empty(napi_env env) {
    napi_value result;
    check(napi_get_undefined(env, &result));
    return result;
}

void set_text(napi_env env, napi_value object, const char* key, const std::string& value) {
    set(env, object, key, string(env, value));
}

std::string text(napi_env env, napi_value value) {
    size_t size;
    check(napi_get_value_string_utf8(env, value, nullptr, 0, &size));
    if (size == 0 || size >= PATH_MAX) unavailable();
    std::string result(size + 1, '\0');
    size_t copied;
    check(napi_get_value_string_utf8(env, value, result.data(), result.size(), &copied));
    result.resize(copied);
    if (copied != size || result.find('\0') != std::string::npos) unavailable();
    return result;
}

std::string property(napi_env env, napi_value input, const char* key) {
    return text(env, get(env, input, key));
}

std::optional<std::string> optional_text(napi_env env, napi_value input, const char* key) {
    auto value = get(env, input, key);
    if (!present(env, value)) return {};
    return text(env, value);
}

std::vector<std::string> strings(napi_env env, napi_value value) {
    uint32_t count;
    check(napi_get_array_length(env, value, &count));
    if (count > 129) unavailable();
    std::vector<std::string> result;
    result.reserve(count);
    for (uint32_t index = 0; index < count; ++index) {
        napi_value entry;
        check(napi_get_element(env, value, index, &entry));
        result.push_back(text(env, entry));
    }
    return result;
}

std::optional<Binding> current_binding(napi_env env, napi_value input) {
    const auto value = get(env, input, "currentBinding");
    if (!present(env, value)) return {};
    return Binding{property(env, value, "path"), strings(env, get(env, value, "chain")), optional_text(env, value, "publicationStagingIdentity")};
}

napi_value encode_page(napi_env env, const Page& page) {
    auto output = object(env);
    set_text(env, output, "name", page.name);
    if (page.path) set_text(env, output, "path", *page.path);
    if (page.parent) set_text(env, output, "parent", *page.parent);
    if (page.selection) set_text(env, output, "selection", *page.selection);
    if (page.next_cursor) set_text(env, output, "nextCursor", *page.next_cursor);
    napi_value children;
    check(napi_create_array_with_length(env, page.children.size(), &children));
    for (size_t i = 0; i < page.children.size(); ++i) {
        const auto& child = page.children[i];
        auto entry = object(env);
        set_text(env, entry, "name", child.name);
        set_text(env, entry, "location", child.location);
        set(env, entry, "selectable", flag(env, child.selectable));
        check(napi_set_element(env, children, static_cast<uint32_t>(i), entry));
    }
    set(env, output, "children", children);
    return output;
}

napi_value encode_binding(napi_env env, const Binding& binding) {
    auto output = object(env);
    set_text(env, output, "path", binding.path);
    napi_value chain;
    check(napi_create_array_with_length(env, binding.chain.size(), &chain));
    for (size_t i = 0; i < binding.chain.size(); ++i) {
        check(napi_set_element(env, chain, static_cast<uint32_t>(i), string(env, binding.chain[i])));
    }
    set(env, output, "chain", chain);
    if (binding.publication_staging_identity) set_text(env, output, "publicationStagingIdentity", *binding.publication_staging_identity);
    return output;
}

struct AddonHost {
    FolderHost folders;
    InlinePublication publication;

    AddonHost(const std::vector<std::string>& roots, const std::vector<std::string>& private_paths,
              const std::optional<std::string>& staging_path)
        : folders(roots, private_paths), publication(folders, staging_path) {}
};

napi_value encode_outcome(napi_env env, PublicationOutcome outcome) {
    auto output = object(env);
    if (outcome == PublicationOutcome::accepted) set_text(env, output, "status", "accepted");
    else if (outcome == PublicationOutcome::uncertain) set_text(env, output, "status", "uncertain");
    else {
        set_text(env, output, "status", "rejected");
        set_text(env, output, "code", outcome == PublicationOutcome::conflict ? "conflict" : "source_unavailable");
    }
    return output;
}

napi_value prepare_publication(napi_env env, InlinePublication& publication, napi_value input) {
    const auto binding = current_binding(env, input);
    if (!binding) unavailable();
    const auto path = strings(env, get(env, input, "path"));
    const auto disposition = property(env, input, "disposition");
    if (disposition != "create" && disposition != "replace") unavailable();
    napi_typedarray_type type;
    size_t size;
    void* bytes;
    check(napi_get_typedarray_info(env, get(env, input, "data"), &type, &size, &bytes, nullptr, nullptr));
    if (type != napi_uint8_array) unavailable();
    try {
        const auto token = publication.prepare(property(env, input, "publicationId"), *binding, path, disposition == "replace",
            static_cast<const unsigned char*>(bytes), size);
        auto result = object(env);
        set_text(env, result, "stage", token);
        return result;
    } catch (const DestinationExists&) {
        return encode_outcome(env, PublicationOutcome::conflict);
    } catch (...) {
        return encode_outcome(env, PublicationOutcome::unavailable);
    }
}

AddonHost& unwrap(napi_env env, napi_value self) {
    void* native = nullptr;
    check(napi_unwrap(env, self, &native));
    if (!native) unavailable();
    return *static_cast<AddonHost*>(native);
}

template <class Callback>
napi_value guarded(napi_env env, Callback callback) noexcept {
    try { return callback(); }
    catch (...) {
        // Paths, native identity and platform errors remain private to the worker.
        napi_throw_error(env, nullptr, "Native folder operation unavailable");
        return nullptr;
    }
}

napi_value invoke(napi_env env, napi_callback_info info) {
    return guarded(env, [&] {
        size_t count = 2;
        napi_value args[2], self;
        check(napi_get_cb_info(env, info, &count, args, &self, nullptr));
        if (count != 2) unavailable();
        auto& addon = unwrap(env, self);
        auto& host = addon.folders;
        const auto operation = text(env, args[0]);
        const auto input = args[1];
        if (operation == "publication.prepare") return prepare_publication(env, addon.publication, input);
        if (operation == "publication.publish") {
            const auto stage = property(env, input, "stage");
            if (stage != property(env, input, "publicationId")) unavailable();
            return encode_outcome(env, addon.publication.publish(stage));
        }
        if (operation == "publication.reconcile") {
            const auto binding = current_binding(env, input);
            if (!binding) unavailable();
            bool never_dispatched = false;
            const auto phase = get(env, input, "neverDispatched");
            if (present(env, phase)) check(napi_get_value_bool(env, phase, &never_dispatched));
            const auto state = addon.publication.recover(property(env, input, "publicationId"), *binding, never_dispatched);
            auto result = object(env);
            set_text(env, result, "state", state == RecoveryOutcome::completed ? "completed" :
                state == RecoveryOutcome::fenced ? "fenced" : "unresolved");
            return result;
        }
        if (operation == "publication.discard") {
            const auto stage = property(env, input, "stage");
            if (stage != property(env, input, "publicationId")) unavailable();
            addon.publication.discard(stage);
            return empty(env);
        }
        const auto draft = property(env, input, "draft");

        if (operation == "folders.open") {
            const auto location = host.open(draft, current_binding(env, input));
            auto result = object(env);
            set_text(env, result, "location", location.token);
            if (location.path) set_text(env, result, "path", *location.path);
            if (location.unavailable) set(env, result, "unavailable", flag(env, true));
            return result;
        }
        if (operation == "folders.browse") {
            return encode_page(env, host.browse(draft, property(env, input, "location"), optional_text(env, input, "cursor")));
        }
        if (operation == "folders.prepare") {
            bool allow_write;
            check(napi_get_value_bool(env, get(env, input, "allowWrite"), &allow_write));
            auto staging_identity = addon.publication.staging_identity();
            auto prepared = host.prepare(draft, optional_text(env, input, "selection"), current_binding(env, input), allow_write);
            auto result = object(env);
            prepared.binding.publication_staging_identity = std::move(staging_identity);
            set(env, result, "binding", encode_binding(env, prepared.binding));
            set_text(env, result, "pin", prepared.pin);
            return result;
        }
        if (operation == "folders.release") host.release(draft, property(env, input, "pin"));
        else if (operation == "folders.closeDraft") host.close_draft(draft);
        else unavailable();
        return empty(env);
    });
}

napi_value close(napi_env env, napi_callback_info info) {
    return guarded(env, [&] {
        size_t count = 0;
        napi_value self;
        check(napi_get_cb_info(env, info, &count, nullptr, &self, nullptr));
        auto& host = unwrap(env, self);
        host.publication.close();
        host.folders.close();
        return empty(env);
    });
}

napi_value create_host(napi_env env, napi_callback_info info) {
    return guarded(env, [&] {
        size_t count = 1;
        napi_value options;
        check(napi_get_cb_info(env, info, &count, &options, nullptr, nullptr));
        if (count != 1) unavailable();
        auto host = std::make_unique<AddonHost>(
            strings(env, get(env, options, "roots")), strings(env, get(env, options, "privatePaths")),
            optional_text(env, options, "stagingPath"));
        const auto result = object(env);
        const napi_property_descriptor methods[] = {
            {"invoke", nullptr, invoke, nullptr, nullptr, nullptr, napi_default, nullptr},
            {"close", nullptr, close, nullptr, nullptr, nullptr, napi_default, nullptr},
        };
        check(napi_define_properties(env, result, 2, methods));
        check(napi_wrap(env, result, host.get(), [](napi_env, void* value, void*) {
            delete static_cast<AddonHost*>(value);
        }, nullptr, nullptr));
        host.release();
        return result;
    });
}

napi_value initialize(napi_env env, napi_value exports) {
    return guarded(env, [&] {
        napi_value version, creator;
        check(napi_create_uint32(env, 1, &version));
        check(napi_create_function(env, "createHost", NAPI_AUTO_LENGTH, create_host, nullptr, &creator));
        set(env, exports, "protocolVersion", version);
        set(env, exports, "createHost", creator);
        return exports;
    });
}

}

NAPI_MODULE(NODE_GYP_MODULE_NAME, initialize)

// SPDX-License-Identifier: MPL-2.0

#include "ffsync/settings.hpp"

#include <charconv>
#include <cstdlib>
#include <initializer_list>
#include <optional>
#include <stdexcept>
#include <thread>
#include <utility>

namespace ffsync {
namespace {

std::optional<std::string> env(std::string_view name) {
    const std::string key(name);
    if (const char* value = std::getenv(key.c_str()); value != nullptr) {
        return std::string(value);
    }
    return std::nullopt;
}

std::optional<std::string> env_first(std::initializer_list<std::string_view> names) {
    for (const auto name : names) {
        if (auto value = env(name); value.has_value() && !value->empty()) {
            return value;
        }
    }
    return std::nullopt;
}

std::expected<std::uint64_t, std::string> parse_unsigned(std::string_view name,
                                                         std::string_view text) {
    std::uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size()) {
        return std::unexpected("invalid value for " + std::string(name) + ": " +
                               std::string(text));
    }
    return value;
}

std::optional<bool> parse_bool(std::string_view text) {
    if (text == "1" || text == "true" || text == "TRUE" || text == "True") {
        return true;
    }
    if (text == "0" || text == "false" || text == "FALSE" || text == "False") {
        return false;
    }
    return std::nullopt;
}

}  // namespace

nlohmann::json ServerLimits::to_json() const {
    return nlohmann::json{
        {"max_post_bytes", max_post_bytes},
        {"max_post_records", max_post_records},
        {"max_record_payload_bytes", max_record_payload_bytes},
        {"max_request_bytes", max_request_bytes},
        {"max_total_bytes", max_total_bytes},
        {"max_total_records", max_total_records},
        {"max_quota_limit", max_quota_limit},
    };
}

Settings Settings::defaults() {
    Settings settings;
    const unsigned hardware = std::thread::hardware_concurrency();
    settings.worker_threads = hardware == 0 ? 4 : hardware;
    return settings;
}

std::expected<Settings, std::string> Settings::from_env() {
    Settings settings = defaults();

    if (auto value = env("SYNC_WORKER_THREADS")) {
        auto parsed = parse_unsigned("SYNC_WORKER_THREADS", *value);
        if (!parsed.has_value()) {
            return std::unexpected(parsed.error());
        }
        settings.worker_threads = static_cast<std::size_t>(*parsed);
    }
    if (auto value = env("SYNC_FASTCGI__SOCKET")) {
        settings.fastcgi_socket = *value;
    }
    if (auto value = env("SYNC_FASTCGI__LISTEN_FD")) {
        auto parsed = parse_unsigned("SYNC_FASTCGI__LISTEN_FD", *value);
        if (!parsed.has_value() || *parsed > 1'000'000) {
            return std::unexpected("invalid SYNC_FASTCGI__LISTEN_FD");
        }
        settings.fastcgi_listen_fd = static_cast<int>(*parsed);
    }
    if (auto value = env("SYNC_FASTCGI__SOCKET_MODE")) {
        unsigned long mode = 0;
        try {
            mode = std::stoul(*value, nullptr, 8);
        } catch (const std::exception&) {
            return std::unexpected("invalid SYNC_FASTCGI__SOCKET_MODE");
        }
        if (mode > 0777) {
            return std::unexpected("invalid SYNC_FASTCGI__SOCKET_MODE");
        }
        settings.fastcgi_socket_mode = static_cast<unsigned>(mode);
    }

    if (auto value = env_first({"SYNC_ffsync__DATABASE_URL", "DATABASE_URL"})) {
        settings.ffsync_database_url = *value;
    }
    if (auto value = env("SYNC_FXA__DATABASE_URL")) {
        settings.fxa_database_url = *value;
    }
    if (auto value = env("SYNC_FXA__BASE_URL")) {
        settings.fxa_base_url = *value;
    }
    if (auto value = env("SYNC_FXA__EMAIL_DOMAIN")) {
        settings.fxa_email_domain = *value;
    }
    if (auto value = env("SYNC_FXA__CLIENT_ID")) {
        settings.fxa_client_id = *value;
    }
    if (auto value = env("SYNC_MASTER_SECRET")) {
        settings.master_secret = *value;
    }
    if (settings.master_secret.empty()) {
        return std::unexpected("SYNC_MASTER_SECRET must be set");
    }
    if (auto value = env("SYNC_FXA__METRICS_HASH_SECRET")) {
        settings.fxa_metrics_hash_secret = *value;
    } else {
        settings.fxa_metrics_hash_secret = settings.master_secret;
    }
    if (auto value = env("SYNC_FXA__TOKEN_DURATION")) {
        auto parsed = parse_unsigned("SYNC_FXA__TOKEN_DURATION", *value);
        if (!parsed.has_value()) {
            return std::unexpected(parsed.error());
        }
        settings.token_duration = *parsed;
    }
    if (auto value = env("SYNC_AUTH__PAM_SERVICE")) {
        settings.pam_service = *value;
    }
    if (settings.pam_service.empty()) {
        return std::unexpected("SYNC_AUTH__PAM_SERVICE must not be empty");
    }

    if (auto value = env("SYNC_ffsync__ENABLE_QUOTA")) {
        const auto parsed = parse_bool(*value);
        if (!parsed.has_value()) {
            return std::unexpected("invalid SYNC_ffsync__ENABLE_QUOTA");
        }
        settings.enable_quota = *parsed;
    }
    if (auto value = env("SYNC_ffsync__ENFORCE_QUOTA")) {
        const auto parsed = parse_bool(*value);
        if (!parsed.has_value()) {
            return std::unexpected("invalid SYNC_ffsync__ENFORCE_QUOTA");
        }
        settings.enforce_quota = *parsed;
    }
    if (auto value = env("SYNC_ffsync__REQUIRE_COLLECTION_DELETE_CONFIRMATION")) {
        const auto parsed = parse_bool(*value);
        if (!parsed.has_value()) {
            return std::unexpected(
                "invalid SYNC_ffsync__REQUIRE_COLLECTION_DELETE_CONFIRMATION");
        }
        settings.require_collection_delete_confirmation = *parsed;
    }

    const auto set_limit = [&](const char* name, std::uint32_t& field)
        -> std::optional<std::string> {
        if (auto value = env(name)) {
            auto parsed = parse_unsigned(name, *value);
            if (!parsed.has_value()) {
                return parsed.error();
            }
            field = static_cast<std::uint32_t>(*parsed);
        }
        return std::nullopt;
    };

    for (const auto& [name, field] :
         std::initializer_list<std::pair<const char*, std::uint32_t*>>{
             {"SYNC_ffsync__LIMITS__MAX_POST_BYTES", &settings.limits.max_post_bytes},
             {"SYNC_ffsync__LIMITS__MAX_POST_RECORDS", &settings.limits.max_post_records},
             {"SYNC_ffsync__LIMITS__MAX_RECORD_PAYLOAD_BYTES",
              &settings.limits.max_record_payload_bytes},
             {"SYNC_ffsync__LIMITS__MAX_REQUEST_BYTES",
              &settings.limits.max_request_bytes},
             {"SYNC_ffsync__LIMITS__MAX_TOTAL_BYTES", &settings.limits.max_total_bytes},
             {"SYNC_ffsync__LIMITS__MAX_TOTAL_RECORDS",
              &settings.limits.max_total_records},
         }) {
        if (auto error = set_limit(name, *field); error.has_value()) {
            return std::unexpected(*error);
        }
    }
    if (auto value = env("SYNC_ffsync__LIMITS__MAX_QUOTA_LIMIT")) {
        auto parsed = parse_unsigned("SYNC_ffsync__LIMITS__MAX_QUOTA_LIMIT", *value);
        if (!parsed.has_value()) {
            return std::unexpected(parsed.error());
        }
        settings.limits.max_quota_limit = *parsed;
    }

    return settings;
}

std::string Settings::limits_json() const {
    return limits.to_json().dump();
}

}  // namespace ffsync

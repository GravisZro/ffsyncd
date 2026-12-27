// SPDX-License-Identifier: MPL-2.0
//
// Runtime configuration.
//
// The service is a FastCGI responder authenticated against Linux accounts via
// PAM. Settings are read from SYNC_* environment variables.

#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace ffsync {

struct ServerLimits {
    std::uint32_t max_post_bytes = 2'621'440;
    std::uint32_t max_post_records = 100;
    std::uint32_t max_record_payload_bytes = 2'621'440;
    std::uint32_t max_request_bytes = 2'625'536;
    std::uint32_t max_total_bytes = 262'144'000;
    std::uint32_t max_total_records = 10'000;
    std::uint64_t max_quota_limit = 2'097'152'000;

    [[nodiscard]] nlohmann::json to_json() const;
};

struct Settings {
    std::size_t worker_threads = 4;

    // FastCGI transport. Either create a Unix socket at `fastcgi_socket`, or
    // adopt an inherited listening descriptor (`fastcgi_listen_fd >= 0`).
    std::string fastcgi_socket = "syncserver.sock";
    int fastcgi_listen_fd = -1;
    unsigned fastcgi_socket_mode = 0660U;

    std::string ffsync_database_url = "ffsync.sqlite3";
    std::string fxa_database_url = "fxa.sqlite3";

    // PAM service name. The host must provide /etc/pam.d/<service>.
    std::string pam_service = "syncserver";

    // Public FxA-compatible root URL (also the content server origin).
    std::string fxa_base_url = "http://localhost:8000";
    std::string fxa_email_domain = "example.com";
    std::string fxa_client_id = "5882386c6d801776";
    // Shared secret for tokenlib/HAWK token signing.
    std::string master_secret;
    std::string fxa_metrics_hash_secret;
    std::uint64_t token_duration = 3600;

    bool enable_quota = false;
    bool enforce_quota = false;
    bool require_collection_delete_confirmation = false;

    ServerLimits limits;
    std::string version = "0.1.0";

    [[nodiscard]] static Settings defaults();
    [[nodiscard]] static std::expected<Settings, std::string> from_env();
    // Load a simple key=value configuration file. Both friendly names
    // (master_secret) and environment-style names (SYNC_MASTER_SECRET) are
    // accepted.
    [[nodiscard]] static std::expected<Settings, std::string> from_config_file(
        std::string_view path);
    // Load the configuration file first, then apply SYNC_* environment
    // overrides. Environment variables win.
    [[nodiscard]] static std::expected<Settings, std::string> from_env_and_config_file(
        std::string_view path);

    [[nodiscard]] std::string limits_json() const;
};

}  // namespace ffsync

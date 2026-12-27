// SPDX-License-Identifier: MPL-2.0
//
// Runtime configuration.
//
// The service is a FastCGI responder authenticated against Linux accounts via
// PAM. Settings are read only from the configuration file.

#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace ffsync {

struct ServerLimits {
  static constexpr std::uint32_t kDefaultMaxPostBytes = 0x00280000;          // 2.5 MiB
  static constexpr std::uint32_t kDefaultMaxRecordPayloadBytes = 0x00280000; // 2.5 MiB
  static constexpr std::uint32_t kDefaultMaxRequestBytes = 0x00281000;       // 2.5 MiB + 4 KiB overhead
  static constexpr std::uint32_t kDefaultMaxTotalBytes = 0x0FA00000;         // 250 MiB
  static constexpr std::uint64_t kDefaultMaxQuotaLimit = 0x7D000000;         // 2000 MiB

  std::uint32_t max_post_bytes = kDefaultMaxPostBytes;
  std::uint32_t max_post_records = 100;
  std::uint32_t max_record_payload_bytes = kDefaultMaxRecordPayloadBytes;
  std::uint32_t max_request_bytes = kDefaultMaxRequestBytes;
  std::uint32_t max_total_bytes = kDefaultMaxTotalBytes;
  std::uint32_t max_total_records = 10000;
  std::uint64_t max_quota_limit = kDefaultMaxQuotaLimit;

  [[nodiscard]] nlohmann::json to_json() const;
};

struct Settings {
  std::size_t worker_threads = 4;

  // FastCGI transport. Either create a Unix socket at `fastcgi_socket`, or
  // adopt an inherited listening descriptor (`fastcgi_listen_fd >= 0`).
  std::string fastcgi_socket = "/run/ffsyncd/ffsyncd.sock";
  int fastcgi_listen_fd = -1;
  unsigned fastcgi_socket_mode = 0660U;

  std::string ffsync_database_url = "/var/lib/ffsyncd/sync.sqlite3";
  std::string fxa_database_url = "/var/lib/ffsyncd/fxa.sqlite3";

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
  // Load a simple key=value configuration file. Only configuration-file
  // keys are read; environment variables are never used for settings.
  [[nodiscard]] static std::expected<Settings, std::string> from_config_file(std::string_view path);

  [[nodiscard]] std::string limits_json() const;
};

} // namespace ffsync

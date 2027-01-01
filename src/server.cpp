// SPDX-License-Identifier: MPL-2.0

#include "server.hpp"

#include <utility>

#include "auth.hpp"
#include "fxa.hpp"
#include "login_throttle.hpp"
#include "sqlite_storage_db.hpp"

namespace ffsync {

SyncServer::SyncServer(Settings settings) : m_settings(std::move(settings)) {}

SyncServer::~SyncServer() {
  if (m_fastcgi != nullptr) {
    m_fastcgi->shutdown();
  }
}

std::expected<void, std::string> SyncServer::initialize() {
  if (m_settings.master_secret.empty()) {
    return std::unexpected("master_secret must be set in the configuration file");
  }

  auto storage = std::make_shared<SqliteStorageDb>(
      m_settings.ffsync_database_url,
      QuotaConfig{.enabled = m_settings.enable_quota,
                  .enforced = m_settings.enforce_quota,
                  .limit = m_settings.limits.max_quota_limit,
                  .max_total_bytes = m_settings.limits.max_total_bytes,
                  .max_total_records = m_settings.limits.max_total_records});
  if (auto result = storage->initialize(); !result.has_value()) {
    return std::unexpected("storage database: " + result.error().to_string());
  }

  auto authenticator = std::make_shared<PamAuthenticator>(m_settings.pam_service);
  auto login_throttle = std::make_shared<LoginThrottle>();

  auto fxa = std::make_shared<FxaService>(m_settings, authenticator, login_throttle);
  if (auto result = fxa->initialize(); !result.has_value()) {
    return std::unexpected("fxa database: " + result.error().to_string());
  }

  m_application = std::make_unique<Application>(m_settings, storage, authenticator, fxa, login_throttle);

  fastcgi::ServerOptions options;
  options.socket_path = m_settings.fastcgi_socket;
  options.listen_fd = m_settings.fastcgi_listen_fd;
  options.socket_mode = m_settings.fastcgi_socket_mode;
  options.max_request_bytes = m_settings.limits.max_request_bytes;
  options.worker_threads = m_settings.worker_threads;
  options.connection_timeout_seconds = m_settings.connection_timeout_seconds;
  m_fastcgi = std::make_unique<fastcgi::Server>(
      options, [this](const http::Request &request) { return m_application->handle(request); });
  return {};
}

std::expected<void, std::string> SyncServer::bind() {
  if (m_fastcgi == nullptr) {
    return std::unexpected("server not initialized");
  }
  return m_fastcgi->bind();
}

std::expected<void, std::string> SyncServer::run() {
  if (m_fastcgi == nullptr) {
    return std::unexpected("server not initialized");
  }
  return m_fastcgi->run();
}

void SyncServer::shutdown() {
  if (m_fastcgi != nullptr) {
    m_fastcgi->shutdown();
  }
}

} // namespace ffsync

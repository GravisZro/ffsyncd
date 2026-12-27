// SPDX-License-Identifier: MPL-2.0

#include "ffsync/server.hpp"

#include <utility>

#include "ffsync/auth.hpp"
#include "ffsync/fxa.hpp"
#include "ffsync/sqlite_storage_db.hpp"

namespace ffsync {

SyncServer::SyncServer(Settings settings) : settings_(std::move(settings)) {}

SyncServer::~SyncServer() {
    if (fastcgi_ != nullptr) {
        fastcgi_->shutdown();
    }
}

std::expected<void, std::string> SyncServer::initialize() {
    if (settings_.master_secret.empty()) {
        return std::unexpected("master_secret must be set in the configuration file");
    }

    auto storage = std::make_shared<SqliteStorageDb>(
        settings_.ffsync_database_url,
        QuotaConfig{.enabled = settings_.enable_quota,
                    .enforced = settings_.enforce_quota,
                    .limit = settings_.limits.max_quota_limit});
    if (auto result = storage->initialize(); !result.has_value()) {
        return std::unexpected("storage database: " + result.error().to_string());
    }

    auto authenticator = std::make_shared<PamAuthenticator>(settings_.pam_service);

    auto fxa = std::make_shared<FxaService>(settings_, authenticator);
    if (auto result = fxa->initialize(); !result.has_value()) {
        return std::unexpected("fxa database: " + result.error().to_string());
    }

    application_ =
        std::make_unique<Application>(settings_, storage, authenticator, fxa);

    fastcgi::ServerOptions options;
    options.socket_path = settings_.fastcgi_socket;
    options.listen_fd = settings_.fastcgi_listen_fd;
    options.socket_mode = settings_.fastcgi_socket_mode;
    options.max_request_bytes = settings_.limits.max_request_bytes;
    options.worker_threads = settings_.worker_threads;
    fastcgi_ = std::make_unique<fastcgi::Server>(
        options, [this](const http::Request& request) {
            return application_->handle(request);
        });
    return {};
}

std::expected<void, std::string> SyncServer::bind() {
    if (fastcgi_ == nullptr) {
        return std::unexpected("server not initialized");
    }
    return fastcgi_->bind();
}

std::expected<void, std::string> SyncServer::run() {
    if (fastcgi_ == nullptr) {
        return std::unexpected("server not initialized");
    }
    return fastcgi_->run();
}

void SyncServer::shutdown() {
    if (fastcgi_ != nullptr) {
        fastcgi_->shutdown();
    }
}

}  // namespace ffsync

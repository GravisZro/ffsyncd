// SPDX-License-Identifier: MPL-2.0

#pragma once

#include <expected>
#include <memory>
#include <string>

#include "ffsync/fastcgi.hpp"
#include "ffsync/handlers.hpp"
#include "ffsync/settings.hpp"

namespace ffsync {

// Owns the database handles, the application and the HTTP server, and wires
// them together from a Settings object.
class SyncServer {
  public:
    explicit SyncServer(Settings settings);
    ~SyncServer();

    SyncServer(const SyncServer&) = delete;
    SyncServer& operator=(const SyncServer&) = delete;

    [[nodiscard]] std::expected<void, std::string> initialize();
    // Create or adopt the FastCGI listening socket without serving requests.
    // Useful before daemonizing so bind errors are reported to the terminal.
    [[nodiscard]] std::expected<void, std::string> bind();
    [[nodiscard]] std::expected<void, std::string> run();
    void shutdown();

    [[nodiscard]] Application& application() { return *application_; }
    [[nodiscard]] fastcgi::Server& fastcgi_server() { return *fastcgi_; }

  private:
    Settings settings_;
    std::unique_ptr<Application> application_;
    std::unique_ptr<fastcgi::Server> fastcgi_;
};

}  // namespace ffsync

// SPDX-License-Identifier: MPL-2.0

#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <string>

#include "ffsync/server.hpp"
#include "test_harness.hpp"

using namespace ffsync;

namespace {

std::string unique_path(std::string_view prefix, std::string_view suffix) {
    static std::uint64_t counter = 0;
    const auto name = std::string(prefix) + "-" + std::to_string(::getpid()) + "-" +
                      std::to_string(++counter) + std::string(suffix);
    return (std::filesystem::temp_directory_path() / name).string();
}

}  // namespace

SYNC_TEST(server, initializes_and_binds) {
    Settings settings;
    settings.master_secret = "secret0";
    settings.ffsync_database_url = unique_path("server-sync", ".sqlite");
    settings.fxa_database_url = unique_path("server-fxa", ".sqlite");
    settings.fastcgi_socket = unique_path("server", ".sock");
    settings.fastcgi_listen_fd = -1;
    settings.pam_service = "login";
    settings.fxa_base_url = "http://localhost:8000";
    settings.fxa_email_domain = "example.com";

    SyncServer server(settings);
    auto initialized = server.initialize();
    CHECK(initialized.has_value());
    if (!initialized.has_value()) {
        return;
    }

    auto bound = server.fastcgi_server().bind();
    CHECK(bound.has_value());
    CHECK(std::filesystem::exists(settings.fastcgi_socket));

    server.shutdown();

    for (const auto& path :
         {settings.ffsync_database_url, settings.fxa_database_url}) {
        for (const auto& suffix : {"", "-wal", "-shm"}) {
            std::error_code error;
            std::filesystem::remove(path + suffix, error);
        }
    }
    std::error_code error;
    std::filesystem::remove(settings.fastcgi_socket, error);
}

SYNC_TEST(server, requires_master_secret) {
    Settings settings;
    settings.ffsync_database_url = unique_path("server-sync", ".sqlite");
    settings.fxa_database_url = unique_path("server-fxa", ".sqlite");
    settings.fastcgi_socket = unique_path("server", ".sock");

    SyncServer server(settings);
    CHECK(!server.initialize().has_value());
}

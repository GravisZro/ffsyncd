// SPDX-License-Identifier: MPL-2.0
//
// syncserver_cpp: Firefox Sync storage service (C++23 FastCGI rewrite).

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <optional>
#include <string>
#include <thread>

#include "ffsync/cli.hpp"
#include "ffsync/daemon.hpp"
#include "ffsync/server.hpp"
#include "ffsync/settings.hpp"

namespace {

volatile std::sig_atomic_t g_stop = 0;

void handle_signal(int /*signal*/) {
    g_stop = 1;
}

}  // namespace

int main(int argc, char* argv[]) {
    auto options = ffsync::parse_cli(argc, argv);
    if (!options.has_value()) {
        std::fprintf(stderr, "configuration error: %s\n", options.error().c_str());
        std::fputs(ffsync::cli_usage().c_str(), stderr);
        return 2;
    }
    if (options->help) {
        std::fputs(ffsync::cli_usage().c_str(), stdout);
        return 0;
    }

    std::optional<std::string> config_path = options->config_path;
    if (options->daemon && !config_path.has_value()) {
        config_path = std::string(ffsync::kDefaultConfigPath);
    }

    auto settings = config_path.has_value()
                        ? ffsync::Settings::from_env_and_config_file(*config_path)
                        : ffsync::Settings::from_env();
    if (!settings.has_value()) {
        std::fprintf(stderr, "configuration error: %s\n", settings.error().c_str());
        return 1;
    }

    ffsync::SyncServer server(*settings);
    if (auto result = server.initialize(); !result.has_value()) {
        std::fprintf(stderr, "startup error: %s\n", result.error().c_str());
        return 1;
    }
    if (auto result = server.bind(); !result.has_value()) {
        std::fprintf(stderr, "startup error: %s\n", result.error().c_str());
        return 1;
    }

    const std::string endpoint = settings->fastcgi_listen_fd >= 0
                                     ? "fd " + std::to_string(
                                                   settings->fastcgi_listen_fd)
                                     : settings->fastcgi_socket;
    std::fprintf(stderr, "FastCGI responder listening on %s\n", endpoint.c_str());

    if (options->daemon) {
        if (auto result = ffsync::daemonize(); !result.has_value()) {
            server.shutdown();
            std::fprintf(stderr, "daemon error: %s\n", result.error().c_str());
            return 1;
        }
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::atomic<bool> watcher_done = false;
    std::thread watcher([&] {
        while (!watcher_done.load()) {
            if (g_stop != 0) {
                server.shutdown();
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    });

    auto result = server.run();
    watcher_done.store(true);
    if (watcher.joinable()) {
        watcher.join();
    }

    if (!result.has_value()) {
        std::fprintf(stderr, "server error: %s\n", result.error().c_str());
        return 1;
    }
    return 0;
}

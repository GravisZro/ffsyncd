// SPDX-License-Identifier: MPL-2.0
//
// syncserver_cpp: Firefox Sync storage service (C++23 FastCGI rewrite).

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <string>
#include <thread>

#include "ffsync/server.hpp"
#include "ffsync/settings.hpp"

namespace {

volatile std::sig_atomic_t g_stop = 0;

void handle_signal(int /*signal*/) {
    g_stop = 1;
}

}  // namespace

int main() {
    auto settings = ffsync::Settings::from_env();
    if (!settings.has_value()) {
        std::fprintf(stderr, "configuration error: %s\n", settings.error().c_str());
        return 1;
    }

    ffsync::SyncServer server(*settings);
    if (auto result = server.initialize(); !result.has_value()) {
        std::fprintf(stderr, "startup error: %s\n", result.error().c_str());
        return 1;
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

    const std::string endpoint = settings->fastcgi_listen_fd >= 0
                                     ? "fd " + std::to_string(
                                                   settings->fastcgi_listen_fd)
                                     : settings->fastcgi_socket;
    std::fprintf(stderr, "FastCGI responder listening on %s\n", endpoint.c_str());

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

// SPDX-License-Identifier: MPL-2.0

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <unistd.h>

#include "ffsync/settings.hpp"
#include "test_harness.hpp"

using namespace ffsync;

namespace {

class ScopedEnv {
  public:
    ScopedEnv(std::string name, std::string value) : name_(std::move(name)) {
        const char* previous = std::getenv(name_.c_str());
        if (previous != nullptr) {
            previous_ = previous;
        }
        ::setenv(name_.c_str(), value.c_str(), 1);
    }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;
    ~ScopedEnv() {
        if (previous_.has_value()) {
            ::setenv(name_.c_str(), previous_->c_str(), 1);
        } else {
            ::unsetenv(name_.c_str());
        }
    }

  private:
    std::string name_;
    std::optional<std::string> previous_;
};

class TempConfig {
  public:
    explicit TempConfig(std::string_view contents) {
        static std::uint64_t counter = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("ffsyncd-settings-" + std::to_string(::getpid()) + "-" +
                 std::to_string(++counter) + ".conf");
        std::ofstream output(path_);
        output << contents;
    }
    TempConfig(const TempConfig&) = delete;
    TempConfig& operator=(const TempConfig&) = delete;
    ~TempConfig() {
        std::error_code error;
        std::filesystem::remove(path_, error);
    }

    [[nodiscard]] std::string path() const { return path_.string(); }

  private:
    std::filesystem::path path_;
};

}  // namespace

SYNC_TEST(settings, defaults_match_protocol_limits) {
    const Settings settings = Settings::defaults();
    CHECK_EQ(settings.limits.max_post_bytes, std::uint32_t{2'621'440});
    CHECK_EQ(settings.limits.max_post_records, std::uint32_t{100});
    CHECK_EQ(settings.limits.max_total_records, std::uint32_t{10'000});
    CHECK_EQ(settings.fastcgi_socket, "syncserver.sock");
    CHECK_EQ(settings.pam_service, "syncserver");
    CHECK_EQ(settings.fastcgi_listen_fd, -1);
}

SYNC_TEST(settings, limits_json_shape) {
    const Settings settings = Settings::defaults();
    const auto document = nlohmann::json::parse(settings.limits_json());
    CHECK_EQ(document["max_post_bytes"].get<int>(), 2'621'440);
    CHECK_EQ(document["max_post_records"].get<int>(), 100);
    CHECK_EQ(document["max_quota_limit"].get<std::uint64_t>(), 2'097'152'000ULL);
}

SYNC_TEST(settings, from_env_reads_sync_variables) {
    ScopedEnv master("SYNC_MASTER_SECRET", "secret0");
    ScopedEnv socket("SYNC_FASTCGI__SOCKET", "/run/sync.sock");
    ScopedEnv mode("SYNC_FASTCGI__SOCKET_MODE", "0660");
    ScopedEnv database("SYNC_ffsync__DATABASE_URL", "/tmp/sync-test.sqlite");
    ScopedEnv fxa_database("SYNC_FXA__DATABASE_URL", "/tmp/fxa-test.sqlite");
    ScopedEnv base("SYNC_FXA__BASE_URL", "https://sync.example.com");
    ScopedEnv domain("SYNC_FXA__EMAIL_DOMAIN", "example.com");
    ScopedEnv pam("SYNC_AUTH__PAM_SERVICE", "syncserver-test");
    ScopedEnv quota("SYNC_ffsync__ENABLE_QUOTA", "true");

    auto settings = Settings::from_env();
    CHECK(settings.has_value());
    CHECK_EQ(settings->fastcgi_socket, "/run/sync.sock");
    CHECK_EQ(settings->fastcgi_socket_mode, 0660U);
    CHECK_EQ(settings->ffsync_database_url, "/tmp/sync-test.sqlite");
    CHECK_EQ(settings->fxa_database_url, "/tmp/fxa-test.sqlite");
    CHECK_EQ(settings->fxa_base_url, "https://sync.example.com");
    CHECK_EQ(settings->fxa_email_domain, "example.com");
    CHECK_EQ(settings->pam_service, "syncserver-test");
    CHECK_EQ(settings->master_secret, "secret0");
    CHECK(settings->enable_quota);
}

SYNC_TEST(settings, from_env_rejects_bad_mode) {
    ScopedEnv master("SYNC_MASTER_SECRET", "secret0");
    ScopedEnv mode("SYNC_FASTCGI__SOCKET_MODE", "999");
    auto settings = Settings::from_env();
    CHECK(!settings.has_value());
}

SYNC_TEST(settings, from_env_requires_master_secret) {
    ::unsetenv("SYNC_MASTER_SECRET");
    auto settings = Settings::from_env();
    CHECK(!settings.has_value());
}

SYNC_TEST(settings, config_file_reads_values) {
    TempConfig config(R"(
# ffsyncd test configuration
master_secret = "file-secret"
fastcgi_socket = /run/ffsyncd-test.sock
ffsync_database_url = /tmp/sync-test.sqlite
SYNC_FXA__DATABASE_URL = "/tmp/fxa-test.sqlite"
worker_threads = 3
fxa_base_url = https://sync.example.com
pam_service = syncserver-test
enable_quota = true
max_post_records = 42
)");

    auto settings = Settings::from_config_file(config.path());
    CHECK(settings.has_value());
    CHECK_EQ(settings->master_secret, "file-secret");
    CHECK_EQ(settings->fxa_metrics_hash_secret, "file-secret");
    CHECK_EQ(settings->fastcgi_socket, "/run/ffsyncd-test.sock");
    CHECK_EQ(settings->ffsync_database_url, "/tmp/sync-test.sqlite");
    CHECK_EQ(settings->fxa_database_url, "/tmp/fxa-test.sqlite");
    CHECK_EQ(settings->worker_threads, std::size_t{3});
    CHECK_EQ(settings->fxa_base_url, "https://sync.example.com");
    CHECK_EQ(settings->pam_service, "syncserver-test");
    CHECK(settings->enable_quota);
    CHECK_EQ(settings->limits.max_post_records, std::uint32_t{42});
}

SYNC_TEST(settings, environment_overrides_config_file) {
    TempConfig config("master_secret = file-secret\nworker_threads = 2\n");
    ScopedEnv master("SYNC_MASTER_SECRET", "env-secret");
    ScopedEnv workers("SYNC_WORKER_THREADS", "5");

    auto settings = Settings::from_env_and_config_file(config.path());
    CHECK(settings.has_value());
    CHECK_EQ(settings->master_secret, "env-secret");
    CHECK_EQ(settings->worker_threads, std::size_t{5});
}

SYNC_TEST(settings, config_file_preserves_base64_padding) {
    TempConfig config("master_secret = \"YWJjZA==\"\n");
    auto settings = Settings::from_config_file(config.path());
    CHECK(settings.has_value());
    CHECK_EQ(settings->master_secret, "YWJjZA==");
}

SYNC_TEST(settings, config_file_requires_master_secret) {
    TempConfig config("fastcgi_socket = /run/ffsyncd.sock\n");
    auto settings = Settings::from_config_file(config.path());
    CHECK(!settings.has_value());
}

SYNC_TEST(settings, config_file_rejects_unknown_keys) {
    TempConfig config("master_secret = secret\nnot_a_setting = 1\n");
    auto settings = Settings::from_config_file(config.path());
    CHECK(!settings.has_value());
}

SYNC_TEST(settings, config_file_missing_is_an_error) {
    auto settings = Settings::from_config_file(
        (std::filesystem::temp_directory_path() / "ffsyncd-does-not-exist.conf")
            .string());
    CHECK(!settings.has_value());
}

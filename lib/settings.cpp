// SPDX-License-Identifier: MPL-2.0

#include "ffsync/settings.hpp"

#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>

namespace ffsync {
namespace {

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

std::string trim(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])) != 0) {
        ++begin;
    }
    while (end > begin &&
           std::isspace(static_cast<unsigned char>(text[end - 1])) != 0) {
        --end;
    }
    return std::string(text.substr(begin, end - begin));
}

std::string unquote(std::string value) {
    if (value.size() >= 2) {
        const char first = value.front();
        const char last = value.back();
        if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
            return value.substr(1, value.size() - 2);
        }
    }
    return value;
}

std::optional<std::string> apply_config_value(Settings& settings, std::string_view key,
                                              std::string_view value) {
    if (key == "master_secret") {
        settings.master_secret = value;
        return std::nullopt;
    }
    if (key == "worker_threads") {
        auto parsed = parse_unsigned(key, value);
        if (!parsed.has_value()) {
            return parsed.error();
        }
        settings.worker_threads = static_cast<std::size_t>(*parsed);
        return std::nullopt;
    }
    if (key == "fastcgi_socket") {
        settings.fastcgi_socket = value;
        return std::nullopt;
    }
    if (key == "fastcgi_listen_fd") {
        auto parsed = parse_unsigned(key, value);
        if (!parsed.has_value()) {
            return parsed.error();
        }
        if (*parsed > 1'000'000) {
            return "invalid value for " + std::string(key) + ": " + std::string(value);
        }
        settings.fastcgi_listen_fd = static_cast<int>(*parsed);
        return std::nullopt;
    }
    if (key == "fastcgi_socket_mode") {
        unsigned long mode = 0;
        try {
            mode = std::stoul(std::string(value), nullptr, 8);
        } catch (const std::exception&) {
            return "invalid value for " + std::string(key) + ": " + std::string(value);
        }
        if (mode > 0777) {
            return "invalid value for " + std::string(key) + ": " + std::string(value);
        }
        settings.fastcgi_socket_mode = static_cast<unsigned>(mode);
        return std::nullopt;
    }
    if (key == "ffsync_database_url" || key == "ffsync_database_path" ||
        key == "sync_database_path") {
        settings.ffsync_database_url = value;
        return std::nullopt;
    }
    if (key == "fxa_database_url" || key == "fxa_database_path") {
        settings.fxa_database_url = value;
        return std::nullopt;
    }
    if (key == "pam_service") {
        settings.pam_service = value;
        return std::nullopt;
    }
    if (key == "fxa_base_url") {
        settings.fxa_base_url = value;
        return std::nullopt;
    }
    if (key == "fxa_email_domain") {
        settings.fxa_email_domain = value;
        return std::nullopt;
    }
    if (key == "fxa_client_id") {
        settings.fxa_client_id = value;
        return std::nullopt;
    }
    if (key == "fxa_metrics_hash_secret") {
        settings.fxa_metrics_hash_secret = value;
        return std::nullopt;
    }
    if (key == "token_duration") {
        auto parsed = parse_unsigned(key, value);
        if (!parsed.has_value()) {
            return parsed.error();
        }
        settings.token_duration = *parsed;
        return std::nullopt;
    }
    if (key == "enable_quota") {
        const auto parsed = parse_bool(value);
        if (!parsed.has_value()) {
            return "invalid value for " + std::string(key) + ": " + std::string(value);
        }
        settings.enable_quota = *parsed;
        return std::nullopt;
    }
    if (key == "enforce_quota") {
        const auto parsed = parse_bool(value);
        if (!parsed.has_value()) {
            return "invalid value for " + std::string(key) + ": " + std::string(value);
        }
        settings.enforce_quota = *parsed;
        return std::nullopt;
    }
    if (key == "require_collection_delete_confirmation") {
        const auto parsed = parse_bool(value);
        if (!parsed.has_value()) {
            return "invalid value for " + std::string(key) + ": " + std::string(value);
        }
        settings.require_collection_delete_confirmation = *parsed;
        return std::nullopt;
    }

    const auto assign_limit = [&](std::uint32_t& field) -> std::optional<std::string> {
        auto parsed = parse_unsigned(key, value);
        if (!parsed.has_value()) {
            return parsed.error();
        }
        field = static_cast<std::uint32_t>(*parsed);
        return std::nullopt;
    };
    if (key == "max_post_bytes") {
        return assign_limit(settings.limits.max_post_bytes);
    }
    if (key == "max_post_records") {
        return assign_limit(settings.limits.max_post_records);
    }
    if (key == "max_record_payload_bytes") {
        return assign_limit(settings.limits.max_record_payload_bytes);
    }
    if (key == "max_request_bytes") {
        return assign_limit(settings.limits.max_request_bytes);
    }
    if (key == "max_total_bytes") {
        return assign_limit(settings.limits.max_total_bytes);
    }
    if (key == "max_total_records") {
        return assign_limit(settings.limits.max_total_records);
    }
    if (key == "max_quota_limit") {
        auto parsed = parse_unsigned(key, value);
        if (!parsed.has_value()) {
            return parsed.error();
        }
        settings.limits.max_quota_limit = *parsed;
        return std::nullopt;
    }

    return "unknown configuration key: " + std::string(key);
}

std::optional<std::string> apply_config_file(Settings& settings, std::string_view path) {
    const std::string filename(path);
    std::ifstream input(filename);
    if (!input) {
        return "cannot open configuration file " + filename + ": " +
               std::strerror(errno);
    }

    std::string line;
    std::size_t line_number = 0;
    while (std::getline(input, line)) {
        ++line_number;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        const std::string trimmed = trim(line);
        if (trimmed.empty() || trimmed.front() == '#' || trimmed.front() == ';') {
            continue;
        }
        const auto equals = trimmed.find('=');
        if (equals == std::string::npos) {
            return filename + ":" + std::to_string(line_number) +
                   ": expected key=value";
        }
        const std::string key = trim(std::string_view(trimmed).substr(0, equals));
        const std::string value =
            unquote(trim(std::string_view(trimmed).substr(equals + 1)));
        if (key.empty()) {
            return filename + ":" + std::to_string(line_number) +
                   ": empty configuration key";
        }
        if (auto error = apply_config_value(settings, key, value); error.has_value()) {
            return filename + ":" + std::to_string(line_number) + ": " + *error;
        }
    }
    if (input.bad()) {
        return "error reading configuration file " + filename;
    }
    return std::nullopt;
}

std::optional<std::string> validate(Settings& settings) {
    if (settings.master_secret.empty()) {
        return "master_secret must be set in the configuration file";
    }
    if (settings.fxa_metrics_hash_secret.empty()) {
        settings.fxa_metrics_hash_secret = settings.master_secret;
    }
    if (settings.pam_service.empty()) {
        return "pam_service must not be empty";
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

std::expected<Settings, std::string> Settings::from_config_file(
    std::string_view path) {
    Settings settings = defaults();
    if (auto error = apply_config_file(settings, path); error.has_value()) {
        return std::unexpected(*error);
    }
    if (auto error = validate(settings); error.has_value()) {
        return std::unexpected(*error);
    }
    return settings;
}

std::string Settings::limits_json() const {
    return limits.to_json().dump();
}

}  // namespace ffsync

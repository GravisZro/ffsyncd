// SPDX-License-Identifier: MPL-2.0
//
// Command-line options for the ffsyncd entry point.

#pragma once

#include <expected>
#include <optional>
#include <string>
#include <string_view>

namespace ffsync {

inline constexpr std::string_view kDefaultConfigPath = "/etc/ffsyncd.conf";

struct CliOptions {
    bool daemon = false;
    bool help = false;
    // Explicit -c/--config value. When daemonizing without this option, the
    // entry point falls back to kDefaultConfigPath.
    std::optional<std::string> config_path;
};

[[nodiscard]] std::expected<CliOptions, std::string> parse_cli(
    int argc, char* const argv[]);

[[nodiscard]] std::string cli_usage();

}  // namespace ffsync

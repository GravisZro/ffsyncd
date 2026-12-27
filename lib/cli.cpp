// SPDX-License-Identifier: MPL-2.0

#include "ffsync/cli.hpp"

namespace ffsync {

std::expected<CliOptions, std::string> parse_cli(int argc, char* const argv[]) {
    CliOptions options;
    for (int i = 1; i < argc; ++i) {
        const std::string_view argument = argv[i] == nullptr ? "" : argv[i];
        if (argument == "-d" || argument == "--daemon") {
            options.daemon = true;
        } else if (argument == "-h" || argument == "--help") {
            options.help = true;
        } else if (argument == "-c" || argument == "--config") {
            if (i + 1 >= argc || argv[i + 1] == nullptr) {
                return std::unexpected("missing argument for " + std::string(argument));
            }
            options.config_path = std::string(argv[++i]);
        } else if (argument.starts_with("--config=")) {
            options.config_path = std::string(argument.substr(9));
        } else if (!argument.empty() && argument.front() == '-') {
            return std::unexpected("unknown option: " + std::string(argument));
        } else {
            return std::unexpected("unexpected argument: " + std::string(argument));
        }
    }
    if (options.config_path.has_value() && options.config_path->empty()) {
        return std::unexpected("configuration file path must not be empty");
    }
    return options;
}

std::string cli_usage() {
    return "usage: ffsyncd [-d] [-c FILE]\n"
           "  -d, --daemon        detach and run in the background\n"
           "  -c, --config FILE   read configuration from FILE\n"
           "                      (default: /etc/ffsyncd.conf with -d)\n"
           "  -h, --help          show this help\n";
}

}  // namespace ffsync

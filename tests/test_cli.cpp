// SPDX-License-Identifier: MPL-2.0

#include <string>
#include <vector>

#include "ffsync/cli.hpp"
#include "test_harness.hpp"

using namespace ffsync;

namespace {

std::expected<CliOptions, std::string> parse(std::vector<std::string> arguments) {
    std::vector<char*> argv;
    argv.reserve(arguments.size());
    for (auto& argument : arguments) {
        argv.push_back(argument.data());
    }
    return parse_cli(static_cast<int>(argv.size()), argv.data());
}

}  // namespace

SYNC_TEST(cli, defaults_to_foreground_without_config) {
    auto options = parse({"ffsyncd"});
    CHECK(options.has_value());
    CHECK(!options->daemon);
    CHECK(!options->help);
    CHECK(!options->config_path.has_value());
}

SYNC_TEST(cli, daemon_uses_default_config_path_later) {
    auto options = parse({"ffsyncd", "-d"});
    CHECK(options.has_value());
    CHECK(options->daemon);
    CHECK(!options->config_path.has_value());
    CHECK_EQ(std::string(kDefaultConfigPath), "/etc/ffsyncd.conf");
}

SYNC_TEST(cli, config_file_can_be_specified) {
    auto short_form = parse({"ffsyncd", "-d", "-c", "/tmp/test.conf"});
    CHECK(short_form.has_value());
    CHECK(short_form->daemon);
    CHECK_EQ(*short_form->config_path, "/tmp/test.conf");

    auto long_form = parse({"ffsyncd", "--config=/tmp/test.conf"});
    CHECK(long_form.has_value());
    CHECK(!long_form->daemon);
    CHECK_EQ(*long_form->config_path, "/tmp/test.conf");
}

SYNC_TEST(cli, help_is_recognized) {
    auto options = parse({"ffsyncd", "--help"});
    CHECK(options.has_value());
    CHECK(options->help);
}

SYNC_TEST(cli, malformed_options_are_rejected) {
    CHECK(!parse({"ffsyncd", "-c"}).has_value());
    CHECK(!parse({"ffsyncd", "-c", ""}).has_value());
    CHECK(!parse({"ffsyncd", "--config="}).has_value());
    CHECK(!parse({"ffsyncd", "--unknown"}).has_value());
    CHECK(!parse({"ffsyncd", "positional"}).has_value());
}

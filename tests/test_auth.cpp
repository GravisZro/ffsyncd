// SPDX-License-Identifier: MPL-2.0

#include <unistd.h>

#include <map>
#include <string>

#include "ffsync/auth.hpp"
#include "ffsync/codec.hpp"
#include "test_harness.hpp"

using namespace ffsync;

namespace {

std::string basic(std::string_view credentials) {
    return "Basic " +
           codec::base64_encode(
               std::span<const std::byte>(
                   reinterpret_cast<const std::byte*>(credentials.data()),
                   credentials.size()));
}

}  // namespace

SYNC_TEST(auth, parses_basic_credentials) {
    auto credentials = parse_basic_authorization(basic("alice:hunter2"));
    CHECK(credentials.has_value());
    CHECK_EQ(credentials->username(), "alice");
    CHECK_EQ(credentials->password(), "hunter2");
}

SYNC_TEST(auth, password_may_contain_colons) {
    auto credentials = parse_basic_authorization(basic("alice:a:b:c"));
    CHECK(credentials.has_value());
    CHECK_EQ(credentials->username(), "alice");
    CHECK_EQ(credentials->password(), "a:b:c");
}

SYNC_TEST(auth, scheme_is_case_insensitive) {
    const std::string encoded = basic("alice:secret").substr(6);
    auto credentials = parse_basic_authorization("basic " + encoded);
    CHECK(credentials.has_value());
    CHECK_EQ(credentials->username(), "alice");
}

SYNC_TEST(auth, rejects_malformed_headers) {
    CHECK(!parse_basic_authorization("").has_value());
    CHECK(!parse_basic_authorization("Bearer token").has_value());
    CHECK(!parse_basic_authorization("Basic").has_value());
    CHECK(!parse_basic_authorization("Basic !!!not-base64!!!").has_value());
    CHECK(!parse_basic_authorization(basic("no-colon")).has_value());
    CHECK(!parse_basic_authorization(basic(":password")).has_value());

    auto empty_password = parse_basic_authorization(basic("alice:"));
    CHECK(empty_password.has_value());
    CHECK_EQ(empty_password->password(), "");
}

SYNC_TEST(auth, static_authenticator) {
    StaticAuthenticator authenticator(
        {{"alice", StaticAuthenticator::Entry{.password = "hunter2", .uid = 1000}},
         {"bob", StaticAuthenticator::Entry{.password = "secret", .uid = 1001}}});

    auto alice = authenticator.authenticate("alice", "hunter2");
    CHECK(alice.has_value());
    CHECK_EQ(alice->username, "alice");
    CHECK_EQ(alice->uid, std::uint64_t{1000});

    auto wrong = authenticator.authenticate("alice", "wrong");
    CHECK(!wrong.has_value());
    CHECK_EQ(wrong.error().status(), 401);

    auto unknown = authenticator.authenticate("carol", "hunter2");
    CHECK(!unknown.has_value());
    CHECK_EQ(unknown.error().status(), 401);
}

SYNC_TEST(auth, pam_rejects_unknown_user) {
    // A user that cannot exist on the host; PAM must fail rather than prompt.
    PamAuthenticator authenticator("login");
    const std::string username =
        "ffsync-nonexistent-" + std::to_string(::getpid());
    auto result = authenticator.authenticate(username, "not-a-password");
    CHECK(!result.has_value());
    CHECK_EQ(result.error().status(), 401);
}

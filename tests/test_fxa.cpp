// SPDX-License-Identifier: MPL-2.0

#include <unistd.h>

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <memory>
#include <string>

#include <sqlite3.h>

#include <nlohmann/json.hpp>

#include "auth.hpp"
#include "codec.hpp"
#include "crypto.hpp"
#include "fxa.hpp"
#include "hawk.hpp"
#include "jwe.hpp"
#include "login_throttle.hpp"
#include "test_harness.hpp"

using namespace ffsync;

static std::string unique_path(std::string_view prefix) {
  static std::uint64_t counter = 0;
  const auto name =
      std::string(prefix) + "-" + std::to_string(::getpid()) + "-" + std::to_string(++counter) + ".sqlite";
  return (std::filesystem::temp_directory_path() / name).string();
}

static http::Request request(http::Method method, std::string path, std::string body = {}, std::string query = {}) {
  http::Request result;
  result.method = method;
  result.method_text = method == http::Method::Post ? "POST" : "GET";
  result.path = std::move(path);
  result.query = std::move(query);
  result.body = std::move(body);
  result.remote_addr = "127.0.0.1";
  result.scheme = "https";
  result.server_name = "sync.example.com";
  result.server_port = 443;
  result.headers.emplace_back("host", "sync.example.com");
  if (!result.body.empty()) {
    result.headers.emplace_back("content-type", "application/json");
  }
  return result;
}

struct Fixture {
  std::string path = unique_path("fxa-test");
  Settings settings;
  std::shared_ptr<Authenticator> authenticator;
  std::shared_ptr<LoginThrottle> throttle;
  std::unique_ptr<FxaService> service;

  Fixture() {
    settings.master_secret = "secret0";
    settings.fxa_metrics_hash_secret = "secret0";
    settings.fxa_database_url = path;
    settings.fxa_client_id = "5882386c6d801776";
    settings.pam_service = "syncserver-test";
    settings.token_duration = 3600;

    authenticator =
        std::make_shared<StaticAuthenticator>(std::map<std::string, StaticAuthenticator::Entry, std::less<>>{
            {"alice", {.password = "hunter2", .uid = 1000}},
            {"bob", {.password = "secret", .uid = 1001}},
        });
    throttle = std::make_shared<LoginThrottle>();
    service = std::make_unique<FxaService>(settings, authenticator, throttle);
    CHECK(service->initialize().has_value());
  }

  ~Fixture() {
    for (const auto &suffix : {"", "-wal", "-shm"}) {
      std::error_code error;
      std::filesystem::remove(path + suffix, error);
    }
  }
};

static std::string form_body(const std::string &challenge, const std::string &keys_jwk,
                             std::string_view password = "hunter2", std::string_view username = "alice") {
  return "username=" + std::string(username) + "&password=" + std::string(password) +
         "&client_id=5882386c6d801776"
         "&scope=https%3A%2F%2Fidentity.mozilla.com%2Fapps%2Foldsync%20profile"
         "&state=state123&code_challenge=" +
         challenge + "&code_challenge_method=S256&keys_jwk=" + keys_jwk;
}

SYNC_TEST(fxa, config_and_page) {
  Fixture fixture;
  auto config = fixture.service->handle(request(http::Method::Get, "/.well-known/fxa-client-configuration"),
                                        {".well-known", "fxa-client-configuration"});
  CHECK(config.has_value());
  CHECK_EQ(config->status, 200);
  const auto body = nlohmann::json::parse(config->body);
  CHECK_EQ(body["auth_server_base_url"], "https://sync.example.com");
  CHECK_EQ(body["sync_tokenserver_base_url"], "https://sync.example.com");

  auto alternate = request(http::Method::Get, "/.well-known/fxa-client-configuration");
  alternate.server_name = "sync.example.org";
  alternate.server_port = 8443;
  auto alternate_config = fixture.service->handle(alternate, {".well-known", "fxa-client-configuration"});
  CHECK(alternate_config.has_value());
  CHECK_EQ(nlohmann::json::parse(alternate_config->body)["auth_server_base_url"], "https://sync.example.org:8443");

  // OpenID discovery is not implemented; only the FxA-specific configuration
  // document is served.
  auto openid = fixture.service->handle(request(http::Method::Get, "/.well-known/openid-configuration"),
                                        {".well-known", "openid-configuration"});
  CHECK(!openid.has_value());

  auto page = fixture.service->handle(request(http::Method::Get, "/"), {});
  CHECK(page.has_value());
  CHECK_EQ(page->status, 200);
  CHECK(page->body.find("WebChannelMessageToChrome") != std::string::npos);
  CHECK(page->body.find("fxaccounts:can_link_account") != std::string::npos);
  CHECK(page->body.find("/settings?") != std::string::npos);

  auto settings = fixture.service->handle(request(http::Method::Get, "/settings"), {"settings"});
  CHECK(settings.has_value());
  CHECK_EQ(settings->status, 200);
  CHECK(settings->body.find("Choose what to sync") != std::string::npos);
  CHECK(settings->body.find("offeredEngines") != std::string::npos);
  CHECK(settings->body.find("declinedEngines") != std::string::npos);
}

SYNC_TEST(fxa, oauth_code_flow_with_scoped_keys) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));

  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());
  const auto keys_jwk = codec::base64url_encode_nopad(crypto::as_bytes(keypair->public_jwk));

  auto login = fixture.service->handle(request(http::Method::Post, "/fxa/login", form_body(challenge, keys_jwk)),
                                       {"fxa", "login"});
  CHECK(login.has_value());
  CHECK_EQ(login->status, 200);
  const auto login_body = nlohmann::json::parse(login->body);
  CHECK_EQ(login_body["email"], "alice@sync.example.com");
  const std::string session_token = login_body["session_token"];
  const std::string code = login_body["code"];

  const nlohmann::json token_request{
      {"grant_type", "authorization_code"},
      {"code", code},
      {"client_id", "5882386c6d801776"},
      {"code_verifier", verifier},
  };
  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token", token_request.dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 200);
  const auto token_body = nlohmann::json::parse(token->body);
  CHECK(token_body.contains("access_token"));
  CHECK(token_body.contains("refresh_token"));
  CHECK(token_body.contains("keys_jwe"));

  auto scoped = jwe::decrypt(token_body["keys_jwe"].get<std::string>(), keypair->private_jwk);
  CHECK(scoped.has_value());
  const auto scoped_json = nlohmann::json::parse(*scoped);
  const auto &key = scoped_json["https://identity.mozilla.com/apps/oldsync"];
  CHECK_EQ(key["kty"], "oct");
  CHECK_EQ(key["scope"], "https://identity.mozilla.com/apps/oldsync");
  CHECK(key["kid"].get<std::string>().find('-') != std::string::npos);
  CHECK_EQ(key["k"].get<std::string>().size(), std::size_t{86});

  auto profile_request = request(http::Method::Get, "/v1/profile");
  profile_request.headers.emplace_back("authorization", "Bearer " + token_body["access_token"].get<std::string>());
  auto profile = fixture.service->handle(profile_request, {"v1", "profile"});
  CHECK(profile.has_value());
  CHECK_EQ(profile->status, 200);
  CHECK_EQ(nlohmann::json::parse(profile->body)["email"], "alice@sync.example.com");

  // Typed Bearer session auth, derived exactly as Firefox derives it.
  const auto token_bytes = codec::hex_decode(session_token);
  CHECK(token_bytes.has_value());
  const auto derived =
      crypto::hkdf_sha256(*token_bytes, {}, crypto::as_bytes("identity.mozilla.com/picl/v1/sessionToken"), 96);
  const std::string session_id = codec::hex_encode(std::span<const std::byte>(derived.data(), 32));
  auto status_request = request(http::Method::Get, "/v1/session/status");
  status_request.headers.emplace_back("authorization", "Bearer fxs_" + session_id);
  auto status = fixture.service->handle(status_request, {"v1", "session", "status"});
  CHECK(status.has_value());
  CHECK_EQ(status->status, 200);

  auto refresh_request = request(http::Method::Post, "/v1/oauth/token",
                                 nlohmann::json{{"grant_type", "refresh_token"},
                                                {"refresh_token", token_body["refresh_token"]},
                                                {"client_id", "5882386c6d801776"}}
                                     .dump());
  auto refreshed = fixture.service->handle(refresh_request, {"v1", "oauth", "token"});
  CHECK(refreshed.has_value());
  CHECK_EQ(refreshed->status, 200);
  CHECK(nlohmann::json::parse(refreshed->body).contains("access_token"));
}

SYNC_TEST(fxa, token_server_issues_hawk_credentials) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));
  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());
  const auto keys_jwk = codec::base64url_encode_nopad(crypto::as_bytes(keypair->public_jwk));

  auto login = fixture.service->handle(request(http::Method::Post, "/fxa/login", form_body(challenge, keys_jwk)),
                                       {"fxa", "login"});
  CHECK(login.has_value());
  const auto login_body = nlohmann::json::parse(login->body);

  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", login_body["code"]},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  const auto access = nlohmann::json::parse(token->body)["access_token"].get<std::string>();

  auto token_request = request(http::Method::Get, "/1.0/sync/1.5");
  token_request.headers.emplace_back("authorization", "Bearer " + access);
  auto issued = fixture.service->handle(token_request, {"1.0", "sync", "1.5"});
  CHECK(issued.has_value());
  CHECK_EQ(issued->status, 200);
  const auto issued_body = nlohmann::json::parse(issued->body);
  CHECK_EQ(issued_body["uid"], 1000);
  CHECK_EQ(issued_body["api_endpoint"], "https://sync.example.com/1.5/1000");
  CHECK_EQ(issued_body["node_type"], "sqlite");

  const std::string id = issued_body["id"];
  const std::string key = issued_body["key"];
  const std::string ts = "1700000000";
  const std::string resource = "/1.5/1000/storage/bookmarks";
  std::string normalized = "hawk.1.header\n" + ts + "\nnonce1\nGET\n" + resource + "\nsync.example.com\n443\n\n\n";
  const auto mac = crypto::hmac_sha256(key, normalized);
  const std::string header =
      "Hawk id=\"" + id + "\", mac=\"" + codec::base64_encode(mac) + "\", nonce=\"nonce1\", ts=\"" + ts + "\"";

  auto payload = hawk::authenticate(header, "GET", "sync.example.com", 443, resource, fixture.settings.master_secret,
                                    1700000000, 52LL * 7 * 24 * 3600);
  CHECK(payload.has_value());
  CHECK_EQ(payload->uid, std::uint64_t{1000});
}

SYNC_TEST(fxa, bad_password_is_rejected) {
  Fixture fixture;
  auto login = fixture.service->handle(request(http::Method::Post, "/fxa/login", form_body("challenge", "", "wrong")),
                                       {"fxa", "login"});
  CHECK(login.has_value());
  CHECK_EQ(login->status, 401);
}

static std::string login(Fixture &fixture, std::string_view verifier, std::string_view password = "hunter2",
                         std::string_view username = "alice");

SYNC_TEST(fxa, failed_logins_are_rate_limited) {
  Fixture fixture;
  const auto attempt = [&fixture](std::string_view password) {
    return fixture.service->handle(request(http::Method::Post, "/fxa/login", form_body("challenge", "", password)),
                                   {"fxa", "login"});
  };

  CHECK_EQ(attempt("wrong")->status, 401);

  // A successful login clears the failure count for this IP.
  login(fixture, "verifier", "hunter2");

  for (int i = 0; i < 3; ++i) {
    CHECK_EQ(attempt("wrong")->status, 401);
  }

  auto blocked = attempt("wrong");
  CHECK(blocked.has_value());
  CHECK_EQ(blocked->status, 429);
  CHECK(blocked->has_header("retry-after"));

  // Even correct credentials are rejected while the cooldown is active.
  auto blocked_good = attempt("hunter2");
  CHECK(blocked_good.has_value());
  CHECK_EQ(blocked_good->status, 429);
}

static std::string session_id(const std::string &session_token) {
  const auto bytes = codec::hex_decode(session_token);
  CHECK(bytes.has_value());
  const auto derived =
      crypto::hkdf_sha256(*bytes, {}, crypto::as_bytes("identity.mozilla.com/picl/v1/sessionToken"), 96);
  return codec::hex_encode(std::span<const std::byte>(derived.data(), 32));
}

static std::string login(Fixture &fixture, std::string_view verifier, std::string_view password,
                         std::string_view username) {
  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());
  const auto keys_jwk = codec::base64url_encode_nopad(crypto::as_bytes(keypair->public_jwk));
  const auto challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));
  auto response = fixture.service->handle(
      request(http::Method::Post, "/fxa/login", form_body(challenge, keys_jwk, password, username)),
      {"fxa", "login"});
  CHECK(response.has_value());
  CHECK_EQ(response->status, 200);
  return response->body;
}

SYNC_TEST(fxa, pkce_mismatch_and_wrong_client_are_rejected) {
  Fixture fixture;
  const auto login_body = nlohmann::json::parse(login(fixture, "correct-verifier"));

  auto bad_verifier = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                                      nlohmann::json{{"grant_type", "authorization_code"},
                                                                     {"code", login_body["code"]},
                                                                     {"client_id", "5882386c6d801776"},
                                                                     {"code_verifier", "wrong-verifier"}}
                                                          .dump()),
                                              {"v1", "oauth", "token"});
  CHECK(bad_verifier.has_value());
  CHECK_EQ(bad_verifier->status, 400);

  auto bad_client = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                                    nlohmann::json{{"grant_type", "authorization_code"},
                                                                   {"code", login_body["code"]},
                                                                   {"client_id", "not-firefox"},
                                                                   {"code_verifier", "correct-verifier"}}
                                                        .dump()),
                                            {"v1", "oauth", "token"});
  CHECK(bad_client.has_value());
  CHECK_EQ(bad_client->status, 400);
}

SYNC_TEST(fxa, session_and_oauth_destroy) {
  Fixture fixture;
  const auto login_body = nlohmann::json::parse(login(fixture, "verifier"));
  const std::string id = session_id(login_body["session_token"]);

  auto status_request = request(http::Method::Get, "/v1/session/status");
  status_request.headers.emplace_back("authorization", "Bearer fxs_" + id);
  CHECK_EQ(fixture.service->handle(status_request, {"v1", "session", "status"})->status, 200);

  auto destroy_request = request(http::Method::Post, "/v1/session/destroy");
  destroy_request.headers.emplace_back("authorization", "Bearer fxs_" + id);
  CHECK_EQ(fixture.service->handle(destroy_request, {"v1", "session", "destroy"})->status, 200);

  auto after_destroy = request(http::Method::Get, "/v1/session/status");
  after_destroy.headers.emplace_back("authorization", "Bearer fxs_" + id);
  CHECK_EQ(fixture.service->handle(after_destroy, {"v1", "session", "status"})->status, 401);
}

SYNC_TEST(fxa, device_registration_and_listing) {
  Fixture fixture;
  const auto login_body = nlohmann::json::parse(login(fixture, "verifier"));
  const std::string id = session_id(login_body["session_token"]);

  auto register_request = request(http::Method::Post, "/v1/account/device",
                                  nlohmann::json{{"name", "test browser"}, {"type", "desktop"}}.dump());
  register_request.headers.emplace_back("authorization", "Bearer fxs_" + id);
  auto registered = fixture.service->handle(register_request, {"v1", "account", "device"});
  CHECK(registered.has_value());
  CHECK_EQ(registered->status, 200);
  CHECK_EQ(nlohmann::json::parse(registered->body)["name"], "test browser");
  CHECK(nlohmann::json::parse(registered->body)["availableCommands"].is_object());
  CHECK_EQ(nlohmann::json::parse(registered->body)["pushEndpointExpired"], false);

  auto list_request = request(http::Method::Get, "/v1/account/devices");
  list_request.headers.emplace_back("authorization", "Bearer fxs_" + id);
  auto listed = fixture.service->handle(list_request, {"v1", "account", "devices"});
  CHECK(listed.has_value());
  CHECK_EQ(listed->status, 200);
  const auto devices = nlohmann::json::parse(listed->body);
  CHECK_EQ(devices.size(), std::size_t{1});
  CHECK_EQ(devices[0]["name"], "test browser");
  CHECK(devices[0]["availableCommands"].is_object());
  CHECK_EQ(devices[0]["pushEndpointExpired"], false);
  CHECK(devices[0]["location"].is_object());
}

SYNC_TEST(fxa, refresh_token_authenticates_account_endpoints) {
  Fixture fixture;
  const std::string verifier = "verifier";
  const auto login_body = nlohmann::json::parse(login(fixture, verifier));

  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", login_body["code"]},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 200);
  const auto token_body = nlohmann::json::parse(token->body);
  const std::string refresh = token_body["refresh_token"];

  auto register_request = request(http::Method::Post, "/v1/account/device",
                                  nlohmann::json{{"name", "mozilla client"}, {"type", "desktop"}}.dump());
  register_request.headers.emplace_back("authorization", "Bearer " + refresh);
  auto registered = fixture.service->handle(register_request, {"v1", "account", "device"});
  CHECK(registered.has_value());
  CHECK_EQ(registered->status, 200);

  auto list_request = request(http::Method::Get, "/v1/account/devices");
  list_request.headers.emplace_back("authorization", "Bearer " + refresh);
  auto listed = fixture.service->handle(list_request, {"v1", "account", "devices"});
  CHECK(listed.has_value());
  CHECK_EQ(listed->status, 200);
  CHECK_EQ(nlohmann::json::parse(listed->body).size(), std::size_t{1});
}

SYNC_TEST(fxa, oauth_destroy_alias) {
  Fixture fixture;
  auto response =
      fixture.service->handle(request(http::Method::Post, "/fxa/cli-login",
                                      nlohmann::json{{"username", "alice"}, {"password", "hunter2"}}.dump()),
                              {"fxa", "cli-login"});
  CHECK(response.has_value());
  CHECK_EQ(response->status, 200);
  const std::string access = nlohmann::json::parse(response->body)["access_token"];

  auto destroy = fixture.service->handle(
      request(http::Method::Post, "/v1/destroy", nlohmann::json{{"token", access}}.dump()), {"v1", "destroy"});
  CHECK(destroy.has_value());
  CHECK_EQ(destroy->status, 200);

  auto profile_request = request(http::Method::Get, "/v1/profile");
  profile_request.headers.emplace_back("authorization", "Bearer " + access);
  auto profile = fixture.service->handle(profile_request, {"v1", "profile"});
  CHECK(profile.has_value());
  CHECK_EQ(profile->status, 401);
}

SYNC_TEST(fxa, malformed_field_types_are_rejected) {
  Fixture fixture;
  // A non-string username takes the same path as an invalid username: 401, not 500.
  auto response = fixture.service->handle(
      request(http::Method::Post, "/fxa/cli-login", R"({"username":5,"password":"hunter2"})"), {"fxa", "cli-login"});
  CHECK(response.has_value());
  CHECK_EQ(response->status, 401);

  auto token = fixture.service->handle(
      request(http::Method::Post, "/v1/oauth/token", R"({"grant_type":5,"code":"x"})"), {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 400);
}

SYNC_TEST(fxa, device_registration_uses_the_client_id) {
  Fixture fixture;
  const auto login_body = nlohmann::json::parse(login(fixture, "verifier"));
  const std::string id = session_id(login_body["session_token"]);

  for (int attempt = 0; attempt < 2; ++attempt) {
    auto registration = request(
        http::Method::Post, "/v1/account/device",
        nlohmann::json{{"id", "client-device"}, {"name", "browser"}, {"type", "desktop"}}.dump());
    registration.headers.emplace_back("authorization", "Bearer fxs_" + id);
    auto response = fixture.service->handle(registration, {"v1", "account", "device"});
    CHECK(response.has_value());
    CHECK_EQ(response->status, 200);
    CHECK_EQ(nlohmann::json::parse(response->body)["id"], "client-device");
  }

  auto list = request(http::Method::Get, "/v1/account/devices");
  list.headers.emplace_back("authorization", "Bearer fxs_" + id);
  auto listed = fixture.service->handle(list, {"v1", "account", "devices"});
  CHECK(listed.has_value());
  CHECK_EQ(nlohmann::json::parse(listed->body).size(), std::size_t{1});
}

SYNC_TEST(fxa, invalid_keys_jwk_does_not_consume_the_code) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));

  auto login_response =
      fixture.service->handle(request(http::Method::Post, "/fxa/login", form_body(challenge, "not-base64!")),
                              {"fxa", "login"});
  CHECK(login_response.has_value());
  CHECK_EQ(login_response->status, 200);
  const std::string code = nlohmann::json::parse(login_response->body)["code"];

  const auto exchange = [&]() {
    return fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                           nlohmann::json{{"grant_type", "authorization_code"},
                                                          {"code", code},
                                                          {"client_id", "5882386c6d801776"},
                                                          {"code_verifier", verifier}}
                                               .dump()),
                                   {"v1", "oauth", "token"});
  };

  auto rejected = exchange();
  CHECK(rejected.has_value());
  CHECK_EQ(rejected->status, 400);
  CHECK_EQ(nlohmann::json::parse(rejected->body)["message"], "Invalid keys_jwk");

  // The code must still be redeemable (it was not marked used).
  auto retried = exchange();
  CHECK(retried.has_value());
  CHECK_EQ(retried->status, 400);
  CHECK_EQ(nlohmann::json::parse(retried->body)["message"], "Invalid keys_jwk");
}

SYNC_TEST(fxa, account_status) {
  Fixture fixture;
  const auto login_body = nlohmann::json::parse(login(fixture, "verifier"));
  const std::string uid = login_body["uid"];

  auto existing = fixture.service->handle(request(http::Method::Get, "/v1/account/status", {}, "uid=" + uid),
                                          {"v1", "account", "status"});
  CHECK(existing.has_value());
  CHECK(nlohmann::json::parse(existing->body)["exists"]);

  auto missing = fixture.service->handle(
      request(http::Method::Get, "/v1/account/status", {}, "uid=00000000000000000000000000000000"),
      {"v1", "account", "status"});
  CHECK(missing.has_value());
  CHECK(!nlohmann::json::parse(missing->body)["exists"]);
}

SYNC_TEST(fxa, cli_login_issues_storage_keys) {
  Fixture fixture;
  auto response =
      fixture.service->handle(request(http::Method::Post, "/fxa/cli-login",
                                      nlohmann::json{{"username", "alice"}, {"password", "hunter2"}}.dump()),
                              {"fxa", "cli-login"});
  CHECK(response.has_value());
  CHECK_EQ(response->status, 200);
  const auto body = nlohmann::json::parse(response->body);
  CHECK_EQ(body["email"], "alice@sync.example.com");
  CHECK_EQ(body["key_a"].get<std::string>().size(), std::size_t{43});
  CHECK_EQ(body["key_b"].get<std::string>().size(), std::size_t{43});
  CHECK(body.contains("access_token"));
  CHECK(body.contains("session_token"));

  auto token_request = request(http::Method::Get, "/1.0/sync/1.5");
  token_request.headers.emplace_back("authorization", "Bearer " + body["access_token"].get<std::string>());
  auto issued = fixture.service->handle(token_request, {"1.0", "sync", "1.5"});
  CHECK(issued.has_value());
  CHECK_EQ(issued->status, 200);
  CHECK_EQ(nlohmann::json::parse(issued->body)["uid"], 1000);
}

SYNC_TEST(fxa, login_requires_s256_pkce_challenge) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const std::string challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));
  const std::string form = "username=alice&password=hunter2&client_id=5882386c6d801776"
                           "&scope=https%3A%2F%2Fidentity.mozilla.com%2Fapps%2Foldsync&state=state123"
                           "&code_challenge=" +
                           challenge;

  auto missing_method =
      fixture.service->handle(request(http::Method::Post, "/fxa/login", form), {"fxa", "login"});
  CHECK(missing_method.has_value());
  CHECK_EQ(missing_method->status, 400);

  auto plain = fixture.service->handle(
      request(http::Method::Post, "/fxa/login", form + "&code_challenge_method=plain"), {"fxa", "login"});
  CHECK(plain.has_value());
  CHECK_EQ(plain->status, 400);

  auto missing_challenge = fixture.service->handle(
      request(http::Method::Post, "/fxa/login",
              "username=alice&password=hunter2&client_id=5882386c6d801776&code_challenge_method=S256"),
      {"fxa", "login"});
  CHECK(missing_challenge.has_value());
  CHECK_EQ(missing_challenge->status, 400);
}

SYNC_TEST(fxa, refresh_token_is_client_bound_and_revocable) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto login_body = nlohmann::json::parse(login(fixture, verifier));
  CHECK_EQ(login_body["code"].get<std::string>().empty(), false);

  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", login_body["code"]},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 200);
  const std::string refresh = nlohmann::json::parse(token->body)["refresh_token"];

  auto wrong_client = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                                      nlohmann::json{{"grant_type", "refresh_token"},
                                                                     {"refresh_token", refresh},
                                                                     {"client_id", "not-firefox"}}
                                                          .dump()),
                                              {"v1", "oauth", "token"});
  CHECK(wrong_client.has_value());
  CHECK_EQ(wrong_client->status, 400);

  auto destroy_request = request(http::Method::Post, "/v1/session/destroy");
  destroy_request.headers.emplace_back("authorization", "Bearer " + refresh);
  auto destroyed = fixture.service->handle(destroy_request, {"v1", "session", "destroy"});
  CHECK(destroyed.has_value());
  CHECK_EQ(destroyed->status, 200);

  auto revoked = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                                 nlohmann::json{{"grant_type", "refresh_token"},
                                                                {"refresh_token", refresh},
                                                                {"client_id", "5882386c6d801776"}}
                                                     .dump()),
                                         {"v1", "oauth", "token"});
  CHECK(revoked.has_value());
  CHECK_EQ(revoked->status, 400);
}

SYNC_TEST(fxa, wrong_typed_keys_jwk_is_rejected_without_500) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));
  const std::string jwk =
      R"({"kty":5,"crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})";
  const auto keys_jwk = codec::base64url_encode_nopad(crypto::as_bytes(jwk));

  auto login_response = fixture.service->handle(
      request(http::Method::Post, "/fxa/login", form_body(challenge, keys_jwk)), {"fxa", "login"});
  CHECK(login_response.has_value());
  CHECK_EQ(login_response->status, 200);
  const std::string code = nlohmann::json::parse(login_response->body)["code"];

  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", code},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 400);
  CHECK_EQ(nlohmann::json::parse(token->body)["message"], "Invalid keys_jwk");
}

SYNC_TEST(fxa, login_validates_client_and_redirect_uri) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));
  const std::string base = "username=alice&password=hunter2&scope=https%3A%2F%2Fidentity.mozilla.com%2Fapps%2Foldsync"
                           "&state=s&code_challenge=" +
                           challenge + "&code_challenge_method=S256";

  auto unknown_client = fixture.service->handle(
      request(http::Method::Post, "/fxa/login", base + "&client_id=not-firefox"), {"fxa", "login"});
  CHECK(unknown_client.has_value());
  CHECK_EQ(unknown_client->status, 400);

  auto bad_redirect = fixture.service->handle(
      request(http::Method::Post, "/fxa/login",
              base + "&client_id=5882386c6d801776&redirect_uri=javascript%3Aalert(1)"),
      {"fxa", "login"});
  CHECK(bad_redirect.has_value());
  CHECK_EQ(bad_redirect->status, 400);

  auto good_redirect = fixture.service->handle(
      request(http::Method::Post, "/fxa/login",
              base + "&client_id=5882386c6d801776&redirect_uri=https%3A%2F%2Fsync.example.com%2Fcb"),
      {"fxa", "login"});
  CHECK(good_redirect.has_value());
  CHECK_EQ(good_redirect->status, 200);
}

SYNC_TEST(fxa, device_id_owned_by_another_account_is_rejected) {
  Fixture fixture;
  const auto alice_login = nlohmann::json::parse(login(fixture, "verifier-alice"));
  const std::string alice_session = session_id(alice_login["session_token"]);

  auto register_alice = request(http::Method::Post, "/v1/account/device",
                                nlohmann::json{{"id", "shared-device"}, {"name", "alice browser"}, {"type", "desktop"}}
                                    .dump());
  register_alice.headers.emplace_back("authorization", "Bearer fxs_" + alice_session);
  auto registered = fixture.service->handle(register_alice, {"v1", "account", "device"});
  CHECK(registered.has_value());
  CHECK_EQ(registered->status, 200);

  const auto bob_login = nlohmann::json::parse(login(fixture, "verifier-bob", "secret", "bob"));
  const std::string bob_session = session_id(bob_login["session_token"]);
  auto register_bob = request(http::Method::Post, "/v1/account/device",
                              nlohmann::json{{"id", "shared-device"}, {"name", "bob browser"}, {"type", "desktop"}}
                                  .dump());
  register_bob.headers.emplace_back("authorization", "Bearer fxs_" + bob_session);
  auto conflict = fixture.service->handle(register_bob, {"v1", "account", "device"});
  CHECK(conflict.has_value());
  CHECK_EQ(conflict->status, 400);

  auto list_alice = request(http::Method::Get, "/v1/account/devices");
  list_alice.headers.emplace_back("authorization", "Bearer fxs_" + alice_session);
  auto listed = fixture.service->handle(list_alice, {"v1", "account", "devices"});
  CHECK(listed.has_value());
  const auto devices = nlohmann::json::parse(listed->body);
  CHECK_EQ(devices.size(), std::size_t{1});
  CHECK_EQ(devices[0]["name"], "alice browser");
}

SYNC_TEST(fxa, destroying_a_session_revokes_tokens_and_devices) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto login_body = nlohmann::json::parse(login(fixture, verifier));

  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", login_body["code"]},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 200);
  const auto token_body = nlohmann::json::parse(token->body);
  const std::string access = token_body["access_token"];
  const std::string refresh = token_body["refresh_token"];

  auto register_device =
      request(http::Method::Post, "/v1/account/device",
              nlohmann::json{{"id", "device-1"}, {"name", "browser"}, {"type", "desktop"}}.dump());
  register_device.headers.emplace_back("authorization", "Bearer " + refresh);
  CHECK_EQ(fixture.service->handle(register_device, {"v1", "account", "device"})->status, 200);

  auto destroy_request = request(http::Method::Post, "/v1/session/destroy");
  destroy_request.headers.emplace_back("authorization", "Bearer " + refresh);
  auto destroyed = fixture.service->handle(destroy_request, {"v1", "session", "destroy"});
  CHECK(destroyed.has_value());
  CHECK_EQ(destroyed->status, 200);

  auto profile_request = request(http::Method::Get, "/v1/profile");
  profile_request.headers.emplace_back("authorization", "Bearer " + access);
  auto profile = fixture.service->handle(profile_request, {"v1", "profile"});
  CHECK(profile.has_value());
  CHECK_EQ(profile->status, 401);

  // A new sign-in must not see the device registered by the destroyed session.
  const auto new_login = nlohmann::json::parse(login(fixture, "verifier-two"));
  const std::string new_session = session_id(new_login["session_token"]);
  auto list = request(http::Method::Get, "/v1/account/devices");
  list.headers.emplace_back("authorization", "Bearer fxs_" + new_session);
  auto listed = fixture.service->handle(list, {"v1", "account", "devices"});
  CHECK(listed.has_value());
  CHECK_EQ(nlohmann::json::parse(listed->body).size(), std::size_t{0});
}

SYNC_TEST(fxa, expired_sessions_are_rejected) {
  Fixture fixture;
  const auto login_body = nlohmann::json::parse(login(fixture, "verifier"));
  const std::string id = session_id(login_body["session_token"]);

  sqlite3 *db = nullptr;
  CHECK_EQ(sqlite3_open(fixture.path.c_str(), &db), SQLITE_OK);
  const std::string sql = "UPDATE sessions SET created_at = " +
                          std::to_string(static_cast<long>(std::time(nullptr)) - 31 * 24 * 3600) +
                          " WHERE id = '" + id + "'";
  CHECK_EQ(sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr), SQLITE_OK);
  sqlite3_close(db);

  auto status_request = request(http::Method::Get, "/v1/session/status");
  status_request.headers.emplace_back("authorization", "Bearer fxs_" + id);
  auto status = fixture.service->handle(status_request, {"v1", "session", "status"});
  CHECK(status.has_value());
  CHECK_EQ(status->status, 401);
}

SYNC_TEST(fxa, key_ids_are_consistent) {
  Fixture fixture;
  auto cli_login = fixture.service->handle(
      request(http::Method::Post, "/fxa/cli-login",
              nlohmann::json{{"username", "alice"}, {"password", "hunter2"}}.dump()),
      {"fxa", "cli-login"});
  CHECK(cli_login.has_value());
  CHECK_EQ(cli_login->status, 200);
  const auto cli_body = nlohmann::json::parse(cli_login->body);
  const std::string key_id = cli_body["key_id"];
  CHECK_EQ(key_id.empty(), false);

  // The scoped-key JWE kid must match the key_id returned by the CLI login.
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));
  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());
  const auto keys_jwk = codec::base64url_encode_nopad(crypto::as_bytes(keypair->public_jwk));
  auto login_response = fixture.service->handle(
      request(http::Method::Post, "/fxa/login", form_body(challenge, keys_jwk)), {"fxa", "login"});
  CHECK(login_response.has_value());
  CHECK_EQ(login_response->status, 200);
  const std::string code = nlohmann::json::parse(login_response->body)["code"];
  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", code},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 200);
  auto decrypted = jwe::decrypt(nlohmann::json::parse(token->body)["keys_jwe"].get<std::string>(),
                                keypair->private_jwk);
  CHECK(decrypted.has_value());
  const auto scoped = nlohmann::json::parse(*decrypted);
  CHECK_EQ(scoped["https://identity.mozilla.com/apps/oldsync"]["kid"], key_id);

  // The token server's fxa_kid must match as well.
  auto token_request = request(http::Method::Get, "/1.0/sync/1.5");
  token_request.headers.emplace_back("authorization", "Bearer " + cli_body["access_token"].get<std::string>());
  auto issued = fixture.service->handle(token_request, {"1.0", "sync", "1.5"});
  CHECK(issued.has_value());
  CHECK_EQ(issued->status, 200);
  const auto signing = crypto::hkdf_sha256(crypto::as_bytes(fixture.settings.master_secret), {},
                                           crypto::as_bytes("services.mozilla.com/tokenlib/v1/signing"));
  auto payload =
      hawk::extract_payload(nlohmann::json::parse(issued->body)["id"].get<std::string>(),
                            crypto::as_string_view(signing), 0);
  CHECK(payload.has_value());
  CHECK_EQ(payload->fxa_kid, key_id);
}

SYNC_TEST(fxa, token_server_requires_oldsync_scope) {
  Fixture fixture;
  const auto login_body = nlohmann::json::parse(login(fixture, "verifier"));
  const std::string uid = login_body["uid"];

  const auto insert_token = [&](const std::string &token, const std::string &scope) {
    const std::string hash = crypto::sha256_hex(token);
    const std::string now = std::to_string(static_cast<long>(std::time(nullptr)));
    const std::string expires = std::to_string(static_cast<long>(std::time(nullptr)) + 3600);
    const std::string sql =
        "INSERT INTO oauth_tokens(token_hash, uid, client_id, scope, kind, created_at, expires_at, session_id) "
        "VALUES('" + hash + "','" + uid + "','5882386c6d801776','" + scope + "','access'," + now + "," + expires +
        ",'')";
    sqlite3 *db = nullptr;
    CHECK_EQ(sqlite3_open(fixture.path.c_str(), &db), SQLITE_OK);
    CHECK_EQ(sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr), SQLITE_OK);
    sqlite3_close(db);
  };

  insert_token("profile-only-token", "profile");
  auto rejected = request(http::Method::Get, "/1.0/sync/1.5");
  rejected.headers.emplace_back("authorization", "Bearer profile-only-token");
  auto rejected_response = fixture.service->handle(rejected, {"1.0", "sync", "1.5"});
  CHECK(rejected_response.has_value());
  CHECK_EQ(rejected_response->status, 401);

  insert_token("oldsync-token", "https://identity.mozilla.com/apps/oldsync");
  auto accepted = request(http::Method::Get, "/1.0/sync/1.5");
  accepted.headers.emplace_back("authorization", "Bearer oldsync-token");
  auto accepted_response = fixture.service->handle(accepted, {"1.0", "sync", "1.5"});
  CHECK(accepted_response.has_value());
  CHECK_EQ(accepted_response->status, 200);
}

SYNC_TEST(fxa, fxa_credentials_requires_oldsync_scope) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto login_body = nlohmann::json::parse(login(fixture, verifier));

  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", login_body["code"]},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 200);
  const std::string refresh = nlohmann::json::parse(token->body)["refresh_token"];

  auto request_credentials = request(http::Method::Post, "/v1/oauth/token",
                                     nlohmann::json{{"grant_type", "fxa-credentials"},
                                                    {"client_id", "5882386c6d801776"},
                                                    {"scope", ""}}
                                         .dump());
  request_credentials.headers.emplace_back("authorization", "Bearer " + refresh);
  auto rejected = fixture.service->handle(request_credentials, {"v1", "oauth", "token"});
  CHECK(rejected.has_value());
  CHECK_EQ(rejected->status, 400);

  auto valid_request = request(http::Method::Post, "/v1/oauth/token",
                               nlohmann::json{{"grant_type", "fxa-credentials"},
                                              {"client_id", "5882386c6d801776"},
                                              {"scope", "https://identity.mozilla.com/apps/oldsync"}}
                                   .dump());
  valid_request.headers.emplace_back("authorization", "Bearer " + refresh);
  auto accepted = fixture.service->handle(valid_request, {"v1", "oauth", "token"});
  CHECK(accepted.has_value());
  CHECK_EQ(accepted->status, 200);
}

SYNC_TEST(fxa, refresh_token_rotation_sequence_and_client_binding) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto login_body = nlohmann::json::parse(login(fixture, verifier));

  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", login_body["code"]},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 200);
  const auto token_body = nlohmann::json::parse(token->body);
  const std::string refresh1 = token_body["refresh_token"];

  const auto refresh_request = [&fixture](const std::string &refresh_token, const std::string &client) {
    return fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                           nlohmann::json{{"grant_type", "refresh_token"},
                                                          {"refresh_token", refresh_token},
                                                          {"client_id", client}}
                                               .dump()),
                                   {"v1", "oauth", "token"});
  };

  // A wrong client id must not rotate the token.
  auto wrong_client = refresh_request(refresh1, "not-firefox");
  CHECK(wrong_client.has_value());
  CHECK_EQ(wrong_client->status, 400);

  auto first = refresh_request(refresh1, "5882386c6d801776");
  CHECK(first.has_value());
  CHECK_EQ(first->status, 200);
  const auto first_body = nlohmann::json::parse(first->body);
  CHECK(first_body.contains("refresh_token"));
  const std::string refresh2 = first_body["refresh_token"];
  CHECK(refresh2 != refresh1);
  const std::string access2 = first_body["access_token"];

  // The new access token works.
  auto profile_request = request(http::Method::Get, "/v1/profile");
  profile_request.headers.emplace_back("authorization", "Bearer " + access2);
  auto profile = fixture.service->handle(profile_request, {"v1", "profile"});
  CHECK(profile.has_value());
  CHECK_EQ(profile->status, 200);

  // The rotated token can no longer authenticate session endpoints, while the
  // new one can.
  auto old_session = request(http::Method::Get, "/v1/account/devices");
  old_session.headers.emplace_back("authorization", "Bearer " + refresh1);
  auto old_session_response = fixture.service->handle(old_session, {"v1", "account", "devices"});
  CHECK(old_session_response.has_value());
  CHECK_EQ(old_session_response->status, 401);

  auto new_session = request(http::Method::Get, "/v1/account/devices");
  new_session.headers.emplace_back("authorization", "Bearer " + refresh2);
  auto new_session_response = fixture.service->handle(new_session, {"v1", "account", "devices"});
  CHECK(new_session_response.has_value());
  CHECK_EQ(new_session_response->status, 200);

  // A second rotation works and supersedes refresh2.
  auto second = refresh_request(refresh2, "5882386c6d801776");
  CHECK(second.has_value());
  CHECK_EQ(second->status, 200);
  const std::string refresh3 = nlohmann::json::parse(second->body)["refresh_token"];
  CHECK(refresh3 != refresh2);

  // Reusing refresh1 is detected; it revokes the whole family, including refresh3.
  auto replay = refresh_request(refresh1, "5882386c6d801776");
  CHECK(replay.has_value());
  CHECK_EQ(replay->status, 400);

  auto after_replay = refresh_request(refresh3, "5882386c6d801776");
  CHECK(after_replay.has_value());
  CHECK_EQ(after_replay->status, 400);
}

SYNC_TEST(fxa, refresh_token_reuse_revokes_tokens_and_session) {
  Fixture fixture;
  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto login_body = nlohmann::json::parse(login(fixture, verifier));

  auto token = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                               nlohmann::json{{"grant_type", "authorization_code"},
                                                              {"code", login_body["code"]},
                                                              {"client_id", "5882386c6d801776"},
                                                              {"code_verifier", verifier}}
                                                   .dump()),
                                       {"v1", "oauth", "token"});
  CHECK(token.has_value());
  CHECK_EQ(token->status, 200);
  const auto token_body = nlohmann::json::parse(token->body);
  const std::string access1 = token_body["access_token"];
  const std::string refresh1 = token_body["refresh_token"];

  auto refreshed = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                                   nlohmann::json{{"grant_type", "refresh_token"},
                                                                  {"refresh_token", refresh1},
                                                                  {"client_id", "5882386c6d801776"}}
                                                       .dump()),
                                           {"v1", "oauth", "token"});
  CHECK(refreshed.has_value());
  CHECK_EQ(refreshed->status, 200);
  const auto refreshed_body = nlohmann::json::parse(refreshed->body);
  const std::string access2 = refreshed_body["access_token"];
  const std::string refresh2 = refreshed_body["refresh_token"];

  // Replay the rotated token.
  auto replay = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                                nlohmann::json{{"grant_type", "refresh_token"},
                                                               {"refresh_token", refresh1},
                                                               {"client_id", "5882386c6d801776"}}
                                                    .dump()),
                                        {"v1", "oauth", "token"});
  CHECK(replay.has_value());
  CHECK_EQ(replay->status, 400);

  // Every token from the family and the sign-in session is now invalid.
  auto refresh2_response = fixture.service->handle(request(http::Method::Post, "/v1/oauth/token",
                                                           nlohmann::json{{"grant_type", "refresh_token"},
                                                                          {"refresh_token", refresh2},
                                                                          {"client_id", "5882386c6d801776"}}
                                                               .dump()),
                                                   {"v1", "oauth", "token"});
  CHECK(refresh2_response.has_value());
  CHECK_EQ(refresh2_response->status, 400);

  for (const auto &access : {access1, access2}) {
    auto profile_request = request(http::Method::Get, "/v1/profile");
    profile_request.headers.emplace_back("authorization", "Bearer " + access);
    auto profile = fixture.service->handle(profile_request, {"v1", "profile"});
    CHECK(profile.has_value());
    CHECK_EQ(profile->status, 401);
  }

  const std::string session = session_id(login_body["session_token"]);
  auto status_request = request(http::Method::Get, "/v1/session/status");
  status_request.headers.emplace_back("authorization", "Bearer fxs_" + session);
  auto status = fixture.service->handle(status_request, {"v1", "session", "status"});
  CHECK(status.has_value());
  CHECK_EQ(status->status, 401);
}

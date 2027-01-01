// SPDX-License-Identifier: MPL-2.0

#include <unistd.h>

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "auth.hpp"
#include "codec.hpp"
#include "crypto.hpp"
#include "fxa.hpp"
#include "hawk.hpp"
#include "handlers.hpp"
#include "login_throttle.hpp"
#include "sqlite_storage_db.hpp"
#include "test_harness.hpp"

using namespace ffsync;

static constexpr std::uint64_t kAliceUid = 1000;

static std::string unique_path(std::string_view prefix) {
  static std::uint64_t counter = 0;
  const auto name =
      std::string(prefix) + "-" + std::to_string(::getpid()) + "-" + std::to_string(++counter) + ".sqlite";
  return (std::filesystem::temp_directory_path() / name).string();
}

static std::string basic_header(std::string_view username, std::string_view password) {
  const std::string credentials = std::string(username) + ":" + std::string(password);
  const std::span<const std::byte> bytes(reinterpret_cast<const std::byte *>(credentials.data()), credentials.size());
  return "Basic " + codec::base64_encode(bytes);
}

struct AppFixture {
  std::string storage_path = unique_path("handlers-storage");
  Settings settings;
  std::shared_ptr<SqliteStorageDb> storage;
  std::shared_ptr<Authenticator> authenticator;
  std::shared_ptr<LoginThrottle> throttle;
  std::unique_ptr<Application> app;

  AppFixture() {
    settings.ffsync_database_url = storage_path;
    settings.pam_service = "syncserver-test";
    settings.master_secret = "secret0";

    storage = std::make_shared<SqliteStorageDb>(storage_path);
    CHECK(storage->initialize().has_value());
    authenticator =
        std::make_shared<StaticAuthenticator>(std::map<std::string, StaticAuthenticator::Entry, std::less<>>{
            {"alice", {.password = "hunter2", .uid = kAliceUid}},
            {"bob", {.password = "secret", .uid = 1001}},
        });
    throttle = std::make_shared<LoginThrottle>();
    app = std::make_unique<Application>(settings, storage, authenticator, nullptr, throttle);
  }

  ~AppFixture() {
    for (const auto &suffix : {"", "-wal", "-shm"}) {
      std::error_code error;
      std::filesystem::remove(storage_path + suffix, error);
    }
  }

  [[nodiscard]] http::Request request(std::uint64_t uid, http::Method method, std::string path, std::string query = {},
                                      std::string body = {}, std::string content_type = "application/json",
                                      bool authenticate = true, std::string_view username = "alice",
                                      std::string_view password = "hunter2") const {
    (void)uid;
    http::Request request;
    request.method = method;
    request.method_text = [&]() -> std::string {
      switch (method) {
      case http::Method::Get:
        return "GET";
      case http::Method::Post:
        return "POST";
      case http::Method::Put:
        return "PUT";
      case http::Method::Delete:
        return "DELETE";
      case http::Method::Other:
        return "OTHER";
      }
      return "OTHER";
    }();
    request.path = std::move(path);
    request.query = std::move(query);
    request.body = std::move(body);
    request.remote_addr = "127.0.0.1";
    request.server_name = "localhost";
    request.server_port = 8000;
    request.headers.emplace_back("host", "localhost:8000");
    if (authenticate) {
      request.headers.emplace_back("authorization", basic_header(username, password));
    }
    if (!request.body.empty()) {
      request.headers.emplace_back("content-type", std::move(content_type));
    }
    return request;
  }
};

static std::optional<std::string> response_header(const http::Response &response, std::string_view name) {
  std::string lowered(name);
  for (auto &c : lowered) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  for (const auto &[header_name, value] : response.headers) {
    std::string candidate = header_name;
    for (auto &c : candidate) {
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (candidate == lowered) {
      return value;
    }
  }
  return std::nullopt;
}

static nlohmann::json body_json(const http::Response &response) {
  return nlohmann::json::parse(response.body, nullptr, false);
}

static http::Request fixture_request(http::Method method, std::string path, std::string body = {}) {
  http::Request request;
  request.method = method;
  request.method_text = method == http::Method::Post ? "POST" : "GET";
  request.path = std::move(path);
  request.body = std::move(body);
  request.server_name = "localhost";
  request.server_port = 8000;
  request.headers.emplace_back("host", "localhost:8000");
  if (!request.body.empty()) {
    request.headers.emplace_back("content-type", "application/json");
  }
  return request;
}

SYNC_TEST(handlers, heartbeat_and_version) {
  AppFixture fixture;
  auto heartbeat =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/__heartbeat__", {}, {}, {}, false));
  CHECK_EQ(heartbeat.status, 200);
  const auto heartbeat_body = body_json(heartbeat);
  CHECK_EQ(heartbeat_body["status"], "Ok");
  CHECK_EQ(heartbeat_body["database"], "Ok");

  auto version = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/__version__", {}, {}, {}, false));
  CHECK_EQ(version.status, 200);
  CHECK_EQ(body_json(version)["version"], "0.2.0");
}

SYNC_TEST(handlers, unknown_route_is_404) {
  AppFixture fixture;
  auto response = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/nope"));
  CHECK_EQ(response.status, 404);
}

SYNC_TEST(handlers, info_collections_empty) {
  AppFixture fixture;
  auto response = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collections"));
  CHECK_EQ(response.status, 200);
  CHECK_EQ(body_json(response).size(), std::size_t{0});
  CHECK_EQ(*response_header(response, "X-Weave-Records"), "0");
  CHECK_EQ(*response_header(response, "X-Last-Modified"), "0.00");
}

SYNC_TEST(handlers, username_may_replace_uid_in_path) {
  AppFixture fixture;
  auto response = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/alice/info/collections"));
  CHECK_EQ(response.status, 200);
}

SYNC_TEST(handlers, put_and_get_bso) {
  AppFixture fixture;
  auto put = fixture.app->handle(fixture.request(kAliceUid, http::Method::Put, "/1.5/1000/storage/bookmarks/abc", {},
                                                 R"({"payload":"hello","sortindex":3})"));
  CHECK_EQ(put.status, 200);
  CHECK(body_json(put).is_number());
  CHECK(response_header(put, "X-Last-Modified").has_value());

  auto get = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks/abc"));
  CHECK_EQ(get.status, 200);
  const auto bso = body_json(get);
  CHECK_EQ(bso["id"], "abc");
  CHECK_EQ(bso["payload"], "hello");
  CHECK_EQ(bso["sortindex"], 3);
  CHECK(bso["modified"].is_number());

  auto missing =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks/missing"));
  CHECK_EQ(missing.status, 404);
}

SYNC_TEST(handlers, post_collection_and_listing) {
  AppFixture fixture;
  auto post = fixture.app->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", {},
                                                  R"([{"id":"a","payload":"1"},{"id":"b","payload":"22"}])"));
  CHECK_EQ(post.status, 200);
  const auto posted = body_json(post);
  CHECK_EQ(posted["success"].size(), std::size_t{2});
  CHECK_EQ(posted["failed"].size(), std::size_t{0});

  auto ids = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks"));
  CHECK_EQ(ids.status, 200);
  CHECK_EQ(body_json(ids).size(), std::size_t{2});
  CHECK_EQ(*response_header(ids, "X-Weave-Records"), "2");

  auto full =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks", "full=1"));
  CHECK_EQ(full.status, 200);
  const auto full_body = body_json(full);
  CHECK_EQ(full_body.size(), std::size_t{2});
  CHECK(full_body[0].contains("payload"));

  auto selected =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks", "ids=a"));
  CHECK_EQ(selected.status, 200);
  CHECK_EQ(body_json(selected).size(), std::size_t{1});
}

SYNC_TEST(handlers, pagination_returns_next_offset) {
  AppFixture fixture;
  auto post = fixture.app->handle(
      fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", {},
                      R"([{"id":"a","payload":"1"},{"id":"b","payload":"2"},{"id":"c","payload":"3"}])"));
  CHECK_EQ(post.status, 200);

  auto first =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks", "limit=2"));
  CHECK_EQ(first.status, 200);
  CHECK_EQ(body_json(first).size(), std::size_t{2});
  const auto offset = response_header(first, "X-Weave-Next-Offset");
  CHECK(offset.has_value());

  auto second = fixture.app->handle(
      fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks", "limit=2&offset=" + *offset));
  CHECK_EQ(second.status, 200);
  CHECK_EQ(body_json(second).size(), std::size_t{1});
  CHECK(!response_header(second, "X-Weave-Next-Offset").has_value());

  auto unlimited =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks", "limit=-1"));
  CHECK_EQ(unlimited.status, 200);
  CHECK_EQ(body_json(unlimited).size(), std::size_t{3});
  CHECK(!response_header(unlimited, "X-Weave-Next-Offset").has_value());
}

SYNC_TEST(handlers, delete_bso_collection_and_storage) {
  AppFixture fixture;
  CHECK_EQ(fixture.app
               ->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", {},
                                        R"([{"id":"a","payload":"1"},{"id":"b","payload":"2"}])"))
               .status,
           200);

  auto deleted = fixture.app->handle(fixture.request(kAliceUid, http::Method::Delete, "/1.5/1000/storage/bookmarks/a"));
  CHECK_EQ(deleted.status, 200);
  CHECK(body_json(deleted)["modified"].is_number());
  const auto deleted_modified = response_header(deleted, "X-Last-Modified");
  CHECK(deleted_modified.has_value());
  CHECK_EQ(std::stod(*deleted_modified), body_json(deleted)["modified"].get<double>());

  auto remaining = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks"));
  CHECK_EQ(body_json(remaining).size(), std::size_t{1});

  auto deleted_collection =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Delete, "/1.5/1000/storage/bookmarks"));
  CHECK_EQ(deleted_collection.status, 200);
  CHECK(body_json(deleted_collection).is_number());

  auto empty = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks"));
  CHECK_EQ(empty.status, 200);
  CHECK_EQ(body_json(empty).size(), std::size_t{0});

  auto deleted_all = fixture.app->handle(fixture.request(kAliceUid, http::Method::Delete, "/1.5/1000/storage"));
  CHECK_EQ(deleted_all.status, 200);
  CHECK(body_json(deleted_all).is_null());
}

SYNC_TEST(handlers, authentication_failures) {
  AppFixture fixture;
  auto missing = fixture.app->handle(
      fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collections", {}, {}, {}, false));
  CHECK_EQ(missing.status, 401);
  CHECK_EQ(body_json(missing), 0);
  CHECK(response_header(missing, "WWW-Authenticate").has_value());

  auto wrong_password = fixture.app->handle(
      fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collections", {}, {}, {}, true, "alice", "wrong"));
  CHECK_EQ(wrong_password.status, 401);

  auto unknown_user = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collections",
                                                          {}, {}, {}, true, "carol", "hunter2"));
  CHECK_EQ(unknown_user.status, 401);

  // Authenticated as alice (uid 1000), but the path names bob's uid.
  auto mismatch = fixture.app->handle(fixture.request(1001, http::Method::Get, "/1.5/1001/info/collections"));
  CHECK_EQ(mismatch.status, 400);
}

SYNC_TEST(handlers, basic_auth_is_rate_limited) {
  AppFixture fixture;
  const auto attempt = [&fixture]() {
    return fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collections", {}, {}, {},
                                               true, "alice", "wrong"));
  };

  CHECK_EQ(attempt().status, 401);

  // A successful login clears the failure count for this IP.
  auto good = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collections", {}, {},
                                                  {}, true, "alice", "hunter2"));
  CHECK_EQ(good.status, 200);

  for (int i = 0; i < 3; ++i) {
    CHECK_EQ(attempt().status, 401);
  }

  auto blocked = attempt();
  CHECK_EQ(blocked.status, 429);
  CHECK(response_header(blocked, "retry-after").has_value());

  auto blocked_good = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collections",
                                                          {}, {}, {}, true, "alice", "hunter2"));
  CHECK_EQ(blocked_good.status, 429);
}

SYNC_TEST(handlers, precondition_headers) {
  AppFixture fixture;
  auto put = fixture.app->handle(
      fixture.request(kAliceUid, http::Method::Put, "/1.5/1000/storage/bookmarks/a", {}, R"({"payload":"x"})"));
  CHECK_EQ(put.status, 200);
  const std::string last_modified = *response_header(put, "X-Last-Modified");

  auto request = fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks");
  request.headers.emplace_back("x-if-modified-since", last_modified);
  auto not_modified = fixture.app->handle(request);
  CHECK_EQ(not_modified.status, 304);

  auto stale = fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks");
  stale.headers.emplace_back("x-if-unmodified-since", "0.00");
  CHECK_EQ(fixture.app->handle(stale).status, 412);
}

SYNC_TEST(handlers, collection_info_endpoints) {
  AppFixture fixture;
  CHECK_EQ(fixture.app
               ->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", {},
                                        R"([{"id":"a","payload":"1"},{"id":"b","payload":"22"}])"))
               .status,
           200);

  auto counts = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collection_counts"));
  CHECK_EQ(counts.status, 200);
  CHECK_EQ(body_json(counts)["bookmarks"], 2);

  auto usage = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/collection_usage"));
  CHECK_EQ(usage.status, 200);
  CHECK_EQ(body_json(usage)["bookmarks"].get<double>(), 3.0 / 1024.0);

  auto quota = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/quota"));
  CHECK_EQ(quota.status, 200);
  const auto quota_body = body_json(quota);
  CHECK_EQ(quota_body.size(), std::size_t{2});
  CHECK(quota_body[1].is_null());
  CHECK_EQ(quota_body[0].get<double>(), 3.0 / 1024.0);

  auto configuration =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/info/configuration"));
  CHECK_EQ(configuration.status, 200);
  CHECK_EQ(body_json(configuration)["max_post_records"], 100);
}

SYNC_TEST(handlers, batch_flow) {
  AppFixture fixture;
  // A batch needs an existing collection.
  CHECK_EQ(fixture.app
               ->handle(fixture.request(kAliceUid, http::Method::Put, "/1.5/1000/storage/bookmarks/seed", {},
                                        R"({"payload":"seed"})"))
               .status,
           200);

  auto created = fixture.app->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks",
                                                     "batch=true", R"([{"id":"b1","payload":"one"}])"));
  CHECK_EQ(created.status, 202);
  const auto created_body = body_json(created);
  CHECK_EQ(created_body["success"].size(), std::size_t{1});
  const std::string batch = created_body["batch"];

  auto appended = fixture.app->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks",
                                                      "batch=" + batch, R"([{"id":"b2","payload":"two"}])"));
  CHECK_EQ(appended.status, 202);

  auto committed = fixture.app->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks",
                                                       "batch=" + batch + "&commit=true", "[]"));
  CHECK_EQ(committed.status, 200);
  CHECK(body_json(committed)["modified"].is_number());

  auto listed =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks", "ids=b1,b2"));
  CHECK_EQ(listed.status, 200);
  CHECK_EQ(body_json(listed).size(), std::size_t{2});

  auto commit_without_batch = fixture.app->handle(
      fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", "commit=true", "[]"));
  CHECK_EQ(commit_without_batch.status, 400);
}

SYNC_TEST(handlers, invalid_content_type_is_415) {
  AppFixture fixture;
  auto response = fixture.app->handle(fixture.request(kAliceUid, http::Method::Put, "/1.5/1000/storage/bookmarks/a", {},
                                                      R"({"payload":"x"})", "application/octet-stream"));
  CHECK_EQ(response.status, 415);
}

SYNC_TEST(handlers, hawk_token_authenticates_storage) {
  AppFixture fixture;
  auto token =
      hawk::make_token(hawk::MakeTokenPlaintext{.node = "http://localhost:8000",
                                                .fxa_kid = "0000000000001-qqo",
                                                .fxa_uid = "alice",
                                                .hashed_device_id = "device",
                                                .hashed_fxa_uid = "uid",
                                                .expires = static_cast<std::uint64_t>(std::time(nullptr) + 3600),
                                                .uid = static_cast<std::int64_t>(kAliceUid),
                                                .tokenserver_origin = "rust"},
                       fixture.settings.master_secret);
  CHECK(token.has_value());

  const std::string ts = std::to_string(std::time(nullptr));
  const std::string resource = "/1.5/1000/info/collections";
  const std::string normalized = "hawk.1.header\n" + ts + "\nnonce1\nGET\n" + resource + "\nlocalhost\n8000\n\n\n";
  const auto mac = crypto::hmac_sha256(token->derived_secret, normalized);
  const std::string header =
      "Hawk id=\"" + token->id + "\", mac=\"" + codec::base64_encode(mac) + "\", nonce=\"nonce1\", ts=\"" + ts + "\"";

  auto request = fixture.request(kAliceUid, http::Method::Get, resource, {}, {}, {}, false);
  request.headers.emplace_back("authorization", header);
  auto response = fixture.app->handle(request);
  CHECK_EQ(response.status, 200);
}

SYNC_TEST(handlers, hawk_token_accepts_ipv6_host_without_port) {
  AppFixture fixture;
  auto token =
      hawk::make_token(hawk::MakeTokenPlaintext{.node = "https://[::1]",
                                                .fxa_kid = "0000000000001-qqo",
                                                .fxa_uid = "alice",
                                                .hashed_device_id = "device",
                                                .hashed_fxa_uid = "uid",
                                                .expires = static_cast<std::uint64_t>(std::time(nullptr) + 3600),
                                                .uid = static_cast<std::int64_t>(kAliceUid),
                                                .tokenserver_origin = "rust"},
                       fixture.settings.master_secret);
  CHECK(token.has_value());

  const std::string ts = std::to_string(std::time(nullptr));
  const std::string resource = "/1.5/1000/info/collections";
  const std::string normalized =
      "hawk.1.header\n" + ts + "\nnonce1\nGET\n" + resource + "\n[::1]\n443\n\n\n";
  const auto mac = crypto::hmac_sha256(token->derived_secret, normalized);
  const std::string header =
      "Hawk id=\"" + token->id + "\", mac=\"" + codec::base64_encode(mac) + "\", nonce=\"nonce1\", ts=\"" + ts + "\"";

  auto request = fixture.request(kAliceUid, http::Method::Get, resource, {}, {}, {}, false);
  request.scheme = "https";
  request.server_name = "[::1]";
  request.server_port = 443;
  request.headers.clear();
  request.headers.emplace_back("host", "[::1]");
  request.headers.emplace_back("authorization", header);
  auto response = fixture.app->handle(request);
  CHECK_EQ(response.status, 200);
}

SYNC_TEST(handlers, hawk_token_uses_https_default_port) {
  AppFixture fixture;
  auto token =
      hawk::make_token(hawk::MakeTokenPlaintext{.node = "https://sync.example.com",
                                                .fxa_kid = "0000000000001-qqo",
                                                .fxa_uid = "alice",
                                                .hashed_device_id = "device",
                                                .hashed_fxa_uid = "uid",
                                                .expires = static_cast<std::uint64_t>(std::time(nullptr) + 3600),
                                                .uid = static_cast<std::int64_t>(kAliceUid),
                                                .tokenserver_origin = "rust"},
                       fixture.settings.master_secret);
  CHECK(token.has_value());

  const std::string ts = std::to_string(std::time(nullptr));
  const std::string resource = "/1.5/1000/info/collections";
  const std::string normalized =
      "hawk.1.header\n" + ts + "\nnonce1\nGET\n" + resource + "\nsync.example.com\n443\n\n\n";
  const auto mac = crypto::hmac_sha256(token->derived_secret, normalized);
  const std::string header =
      "Hawk id=\"" + token->id + "\", mac=\"" + codec::base64_encode(mac) + "\", nonce=\"nonce1\", ts=\"" + ts + "\"";

  auto request = fixture.request(kAliceUid, http::Method::Get, resource, {}, {}, {}, false);
  request.scheme = "https";
  request.headers.clear();
  request.headers.emplace_back("host", "sync.example.com");
  request.headers.emplace_back("authorization", header);
  auto response = fixture.app->handle(request);
  CHECK_EQ(response.status, 200);
}

SYNC_TEST(handlers, declared_batch_size_is_checked) {
  AppFixture fixture;
  auto request = fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", {}, "[]");
  request.headers.emplace_back("x-weave-records", "101");
  auto response = fixture.app->handle(request);
  CHECK_EQ(response.status, 413);
  CHECK_EQ(body_json(response), 17);
}

SYNC_TEST(handlers, newlines_body_accepts_empty_and_blank_lines) {
  AppFixture fixture;
  auto empty_request = fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", {}, "",
                                       "application/newlines");
  empty_request.headers.emplace_back("content-type", "application/newlines");
  auto empty = fixture.app->handle(empty_request);
  CHECK_EQ(empty.status, 200);
  CHECK_EQ(body_json(empty)["success"].size(), std::size_t{0});

  auto blank = fixture.app->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", {},
                                                   "{\"id\":\"a\",\"payload\":\"1\"}\n\n",
                                                   "application/newlines"));
  CHECK_EQ(blank.status, 200);
  CHECK_EQ(body_json(blank)["success"].size(), std::size_t{1});
}

SYNC_TEST(handlers, commit_without_a_body_applies_the_batch) {
  AppFixture fixture;
  CHECK_EQ(fixture.app
               ->handle(fixture.request(kAliceUid, http::Method::Put, "/1.5/1000/storage/bookmarks/seed", {},
                                        R"({"payload":"seed"})"))
               .status,
           200);
  auto created = fixture.app->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks",
                                                     "batch=true", R"([{"id":"b1","payload":"one"}])"));
  CHECK_EQ(created.status, 202);
  const std::string batch = body_json(created)["batch"];

  // A bodyless commit (no Content-Type at all) must still apply the batch.
  auto commit = fixture.app->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks",
                                                    "batch=" + batch + "&commit=true"));
  CHECK_EQ(commit.status, 200);

  auto listed = fixture.app->handle(fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks",
                                                    "ids=b1"));
  CHECK_EQ(body_json(listed).size(), std::size_t{1});
}

SYNC_TEST(handlers, empty_batch_parameter_is_rejected) {
  AppFixture fixture;
  auto response = fixture.app->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks",
                                                      "batch=", R"([{"id":"a","payload":"1"}])"));
  CHECK_EQ(response.status, 400);
}

SYNC_TEST(handlers, put_rejects_mismatched_id_and_collection) {
  AppFixture fixture;
  auto id_mismatch =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Put, "/1.5/1000/storage/bookmarks/urlid", {},
                                          R"({"id":"other","payload":"x"})"));
  CHECK_EQ(id_mismatch.status, 400);

  auto collection_mismatch =
      fixture.app->handle(fixture.request(kAliceUid, http::Method::Put, "/1.5/1000/storage/bookmarks/urlid", {},
                                          R"({"collection":"prefs","payload":"x"})"));
  CHECK_EQ(collection_mismatch.status, 400);

  auto matching = fixture.app->handle(
      fixture.request(kAliceUid, http::Method::Put, "/1.5/1000/storage/bookmarks/urlid", {},
                      R"({"id":"urlid","collection":"bookmarks","payload":"x"})"));
  CHECK_EQ(matching.status, 200);
}

SYNC_TEST(handlers, out_of_range_numbers_are_rejected) {
  AppFixture fixture;
  auto big_sortindex = fixture.app->handle(fixture.request(kAliceUid, http::Method::Put,
                                                           "/1.5/1000/storage/bookmarks/a", {},
                                                           R"({"payload":"x","sortindex":18446744073709551615})"));
  CHECK_EQ(big_sortindex.status, 400);

  auto big_ttl = fixture.app->handle(fixture.request(kAliceUid, http::Method::Put,
                                                     "/1.5/1000/storage/bookmarks/a", {},
                                                     R"({"payload":"x","ttl":18446744073709551615})"));
  CHECK_EQ(big_ttl.status, 400);

  auto negative = fixture.app->handle(fixture.request(kAliceUid, http::Method::Put,
                                                      "/1.5/1000/storage/bookmarks/a", {},
                                                      R"({"payload":"x","sortindex":-5})"));
  CHECK_EQ(negative.status, 200);
}

SYNC_TEST(handlers, accept_newlines_is_matched_by_media_type) {
  AppFixture fixture;
  CHECK_EQ(fixture.app
               ->handle(fixture.request(kAliceUid, http::Method::Post, "/1.5/1000/storage/bookmarks", {},
                                        R"([{"id":"a","payload":"1"}])"))
               .status,
           200);

  auto json_request = fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks");
  json_request.headers.emplace_back("accept", "text/x-application/newlines");
  auto json_response = fixture.app->handle(json_request);
  CHECK_EQ(json_response.status, 200);
  CHECK_EQ(body_json(json_response).size(), std::size_t{1});

  auto newlines_request = fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks");
  newlines_request.headers.emplace_back("accept", "text/plain, application/newlines;q=0.9");
  auto newlines_response = fixture.app->handle(newlines_request);
  CHECK_EQ(newlines_response.status, 200);
  CHECK(newlines_response.body.find("\"a\"") != std::string::npos);
  CHECK_EQ(newlines_response.body.find('['), std::string::npos);

  // Media types are case-insensitive.
  auto mixed_case = fixture.request(kAliceUid, http::Method::Get, "/1.5/1000/storage/bookmarks");
  mixed_case.headers.emplace_back("accept", "Application/Newlines");
  auto mixed_response = fixture.app->handle(mixed_case);
  CHECK_EQ(mixed_response.status, 200);
  CHECK_EQ(mixed_response.body.find('['), std::string::npos);
}

SYNC_TEST(handlers, hawk_payload_hash_is_verified) {
  AppFixture fixture;
  auto token =
      hawk::make_token(hawk::MakeTokenPlaintext{.node = "http://localhost:8000",
                                                .fxa_kid = "0000000000001-qqo",
                                                .fxa_uid = "alice",
                                                .hashed_device_id = "device",
                                                .hashed_fxa_uid = "uid",
                                                .expires = static_cast<std::uint64_t>(std::time(nullptr) + 3600),
                                                .uid = static_cast<std::int64_t>(kAliceUid),
                                                .tokenserver_origin = "rust"},
                       fixture.settings.master_secret);
  CHECK(token.has_value());

  const std::string ts = std::to_string(std::time(nullptr));
  const std::string resource = "/1.5/1000/storage/bookmarks/h1";
  const std::string body = R"({"payload":"x"})";
  const std::string content_type = "application/json";
  const auto hash = codec::base64_encode(crypto::sha256("hawk.1.payload\n" + content_type + "\n" + body));

  const auto header_for = [&](const std::string &hash_value, const std::string &nonce) {
    const std::string normalized =
        "hawk.1.header\n" + ts + "\n" + nonce + "\nPUT\n" + resource + "\nlocalhost\n8000\n" + hash_value + "\n\n";
    const auto mac = crypto::hmac_sha256(token->derived_secret, normalized);
    return "Hawk id=\"" + token->id + "\", mac=\"" + codec::base64_encode(mac) + "\", nonce=\"" + nonce +
           "\", ts=\"" + ts + "\", hash=\"" + hash_value + "\"";
  };

  auto good = fixture.request(kAliceUid, http::Method::Put, resource, {}, body, content_type, false);
  good.headers.emplace_back("authorization", header_for(hash, "nonce-good"));
  CHECK_EQ(fixture.app->handle(good).status, 200);

  auto bad = fixture.request(kAliceUid, http::Method::Put, resource, {}, body, content_type, false);
  bad.headers.emplace_back("authorization",
                           header_for("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "nonce-bad"));
  CHECK_EQ(fixture.app->handle(bad).status, 401);
}

SYNC_TEST(handlers, fxa_login_to_storage_chain) {
  const std::string storage_path = unique_path("handlers-fxa-storage");
  const std::string fxa_path = unique_path("handlers-fxa-db");

  Settings settings;
  settings.master_secret = "secret0";
  settings.fxa_metrics_hash_secret = "secret0";
  settings.ffsync_database_url = storage_path;
  settings.fxa_database_url = fxa_path;
  settings.fxa_client_id = "5882386c6d801776";
  settings.pam_service = "syncserver-test";

  auto storage = std::make_shared<SqliteStorageDb>(storage_path);
  CHECK(storage->initialize().has_value());
  auto authenticator =
      std::make_shared<StaticAuthenticator>(std::map<std::string, StaticAuthenticator::Entry, std::less<>>{
          {"alice", {.password = "hunter2", .uid = kAliceUid}},
      });
  auto fxa = std::make_shared<FxaService>(settings, authenticator);
  CHECK(fxa->initialize().has_value());
  Application app(settings, storage, authenticator, fxa);

  auto page = app.handle(fixture_request(http::Method::Get, "/"));
  CHECK_EQ(page.status, 200);
  CHECK(page.body.find("WebChannelMessageToChrome") != std::string::npos);

  auto config = app.handle(fixture_request(http::Method::Get, "/.well-known/fxa-client-configuration"));
  CHECK_EQ(config.status, 200);

  const std::string verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  const auto challenge = codec::base64url_encode_nopad(crypto::sha256(verifier));
  const std::string login_body = "username=alice&password=hunter2&client_id=5882386c6d801776"
                                 "&scope=https%3A%2F%2Fidentity.mozilla.com%2Fapps%2Foldsync"
                                 "&state=state123&code_challenge=" +
                                 challenge + "&code_challenge_method=S256";
  auto login = app.handle(fixture_request(http::Method::Post, "/fxa/login", login_body));
  CHECK_EQ(login.status, 200);
  const auto login_json = nlohmann::json::parse(login.body);

  auto token = app.handle(fixture_request(http::Method::Post, "/v1/oauth/token",
                                          nlohmann::json{{"grant_type", "authorization_code"},
                                                         {"code", login_json["code"]},
                                                         {"client_id", "5882386c6d801776"},
                                                         {"code_verifier", verifier}}
                                              .dump()));
  CHECK_EQ(token.status, 200);
  const std::string access = nlohmann::json::parse(token.body)["access_token"].get<std::string>();

  auto token_request = fixture_request(http::Method::Get, "/1.0/sync/1.5");
  token_request.headers.emplace_back("authorization", "Bearer " + access);
  auto issued = app.handle(token_request);
  CHECK_EQ(issued.status, 200);
  const auto issued_json = nlohmann::json::parse(issued.body);
  CHECK_EQ(issued_json["uid"], 1000);

  const std::string resource = "/1.5/1000/info/collections";
  const std::string ts = std::to_string(std::time(nullptr));
  const std::string normalized = "hawk.1.header\n" + ts + "\nnonce1\nGET\n" + resource + "\nlocalhost\n8000\n\n\n";
  const auto mac = crypto::hmac_sha256(issued_json["key"].get<std::string>(), normalized);
  const std::string header = "Hawk id=\"" + issued_json["id"].get<std::string>() + "\", mac=\"" +
                             codec::base64_encode(mac) + "\", nonce=\"nonce1\", ts=\"" + ts + "\"";
  auto storage_request = fixture_request(http::Method::Get, resource);
  storage_request.headers.emplace_back("authorization", header);
  auto storage_response = app.handle(storage_request);
  CHECK_EQ(storage_response.status, 200);
  CHECK_EQ(body_json(storage_response).size(), std::size_t{0});

  std::error_code error;
  for (const auto &path : {storage_path, fxa_path}) {
    for (const auto &suffix : {"", "-wal", "-shm"}) {
      std::filesystem::remove(path + suffix, error);
    }
  }
}

// SPDX-License-Identifier: MPL-2.0

#include <cstdint>
#include <string>

#include "codec.hpp"
#include "crypto.hpp"
#include "hawk.hpp"
#include "test_harness.hpp"

using namespace ffsync;

static constexpr std::int64_t kNow = 1700000000;

static std::string make_header(std::string_view id, std::string_view key, std::string_view method,
                               std::string_view host, std::uint16_t port, std::string_view resource,
                               std::string_view ts = "1700000000") {
  std::string normalized = "hawk.1.header\n";
  normalized += ts;
  normalized += "\nnonce1\n";
  normalized += method;
  normalized += "\n";
  normalized += resource;
  normalized += "\n";
  normalized += host;
  normalized += "\n";
  normalized += std::to_string(port);
  normalized += "\n\n\n";
  const auto mac = crypto::hmac_sha256(key, normalized);
  return "Hawk id=\"" + std::string(id) + "\", mac=\"" + codec::base64_encode(mac) + "\", nonce=\"nonce1\", ts=\"" +
         std::string(ts) + "\"";
}

static std::string make_header_with_hash(std::string_view id, std::string_view key, std::string_view method,
                                         std::string_view host, std::uint16_t port, std::string_view resource,
                                         std::string_view hash, std::string_view ts = "1700000000") {
  std::string normalized = "hawk.1.header\n";
  normalized += ts;
  normalized += "\nnonce1\n";
  normalized += method;
  normalized += "\n";
  normalized += resource;
  normalized += "\n";
  normalized += host;
  normalized += "\n";
  normalized += std::to_string(port);
  normalized += "\n";
  normalized += hash;
  normalized += "\n\n";
  const auto mac = crypto::hmac_sha256(key, normalized);
  return "Hawk id=\"" + std::string(id) + "\", mac=\"" + codec::base64_encode(mac) + "\", nonce=\"nonce1\", ts=\"" +
         std::string(ts) + "\", hash=\"" + std::string(hash) + "\"";
}

static hawk::MakeTokenPlaintext plaintext(std::uint64_t expires = 2000000000) {
  return hawk::MakeTokenPlaintext{
      .node = "https://sync.example.com",
      .fxa_kid = "0000000000001-qqo",
      .fxa_uid = "fxa-user",
      .hashed_device_id = "device",
      .hashed_fxa_uid = "uid",
      .expires = expires,
      .uid = 1000,
      .tokenserver_origin = "rust",
  };
}

SYNC_TEST(hawk, token_roundtrip_and_request_auth) {
  const std::string master = "secret0";
  auto token = hawk::make_token(plaintext(), master);
  CHECK(token.has_value());

  const auto header =
      make_header(token->id, token->derived_secret, "GET", "sync.example.com", 443, "/1.5/1000/storage/bookmarks");
  auto payload = hawk::authenticate(header, "GET", "sync.example.com", 443, "/1.5/1000/storage/bookmarks", master, kNow,
                                    52LL * 7 * 24 * 3600);
  CHECK(payload.has_value());
  CHECK_EQ(payload->uid, std::uint64_t{1000});
  CHECK_EQ(payload->fxa_uid, "fxa-user");
}

SYNC_TEST(hawk, tampered_mac_is_rejected) {
  const std::string master = "secret0";
  auto token = hawk::make_token(plaintext(), master);
  CHECK(token.has_value());
  auto header = make_header(token->id, token->derived_secret, "GET", "sync.example.com", 443, "/1.5/1000/storage/x");
  header[header.find("mac=\"") + 5] ^= 1;
  CHECK(!hawk::authenticate(header, "GET", "sync.example.com", 443, "/1.5/1000/storage/x", master, kNow,
                            52LL * 7 * 24 * 3600)
             .has_value());
}

SYNC_TEST(hawk, expired_token_is_rejected) {
  const std::string master = "secret0";
  auto token = hawk::make_token(plaintext(1600000000), master);
  CHECK(token.has_value());
  const auto header =
      make_header(token->id, token->derived_secret, "GET", "sync.example.com", 443, "/1.5/1000/storage/x");
  CHECK(!hawk::authenticate(header, "GET", "sync.example.com", 443, "/1.5/1000/storage/x", master, kNow,
                            52LL * 7 * 24 * 3600)
             .has_value());
}

SYNC_TEST(hawk, wrong_master_secret_is_rejected) {
  auto token = hawk::make_token(plaintext(), "secret0");
  CHECK(token.has_value());
  const auto header =
      make_header(token->id, token->derived_secret, "GET", "sync.example.com", 443, "/1.5/1000/storage/x");
  CHECK(!hawk::authenticate(header, "GET", "sync.example.com", 443, "/1.5/1000/storage/x", "different", kNow,
                            52LL * 7 * 24 * 3600)
             .has_value());
}

SYNC_TEST(hawk, replay_and_stale_timestamps_are_rejected) {  const std::string master = "secret0";
  auto token = hawk::make_token(plaintext(), master);
  CHECK(token.has_value());
  const auto header =
      make_header(token->id, token->derived_secret, "GET", "sync.example.com", 443, "/1.5/1000/storage/x");

  hawk::NonceCache cache;
  CHECK(hawk::authenticate(header, "GET", "sync.example.com", 443, "/1.5/1000/storage/x", master, kNow, 60, &cache)
            .has_value());
  CHECK(!hawk::authenticate(header, "GET", "sync.example.com", 443, "/1.5/1000/storage/x", master, kNow, 60, &cache)
             .has_value());

  hawk::NonceCache fresh;
  CHECK(!hawk::authenticate(header, "GET", "sync.example.com", 443, "/1.5/1000/storage/x", master, kNow + 61, 60,
                            &fresh)
             .has_value());
}

SYNC_TEST(hawk, payload_hash_is_verified) {
  const std::string master = "secret0";
  auto token = hawk::make_token(plaintext(), master);
  CHECK(token.has_value());

  const std::string content_type = "application/json";
  const std::string body = R"({"payload":"x"})";
  const std::string resource = "/1.5/1000/storage/bookmarks";
  const std::string hash =
      codec::base64_encode(crypto::sha256("hawk.1.payload\n" + content_type + "\n" + body));

  const auto header =
      make_header_with_hash(token->id, token->derived_secret, "POST", "sync.example.com", 443, resource, hash);
  CHECK(hawk::authenticate(header, "POST", "sync.example.com", 443, resource, master, kNow, 60, nullptr, content_type,
                           body)
            .has_value());
  CHECK(!hawk::authenticate(header, "POST", "sync.example.com", 443, resource, master, kNow, 60, nullptr,
                            content_type, "different body")
             .has_value());

  // Clients that hash the body without a content type are accepted as well.
  const std::string hash_without_content_type = codec::base64_encode(crypto::sha256("hawk.1.payload\n\n" + body));
  const auto lenient_header = make_header_with_hash(token->id, token->derived_secret, "POST", "sync.example.com", 443,
                                                    resource, hash_without_content_type);
  CHECK(hawk::authenticate(lenient_header, "POST", "sync.example.com", 443, resource, master, kNow, 60, nullptr,
                           content_type, body)
            .has_value());
}

SYNC_TEST(hawk, nonce_cache_evicts_instead_of_rejecting) {
  hawk::NonceCache cache;
  for (std::size_t i = 0; i < 65536; ++i) {
    CHECK(cache.check_and_record("id", "1700000000", std::to_string(i), kNow, 60));
  }
  // The cache is full of unexpired entries; a fresh request must still be served.
  CHECK(cache.check_and_record("id", "1700000000", "fresh", kNow, 60));
}

SYNC_TEST(hawk, quoted_values_support_escaped_quotes) {
  auto header = hawk::parse_header(R"(Hawk id="a\"b", ts="1", nonce="n", mac="m", ext="line\"quote")");
  CHECK(header.has_value());
  CHECK_EQ(header->id, "a\"b");
  CHECK_EQ(header->ext, "line\"quote");
}

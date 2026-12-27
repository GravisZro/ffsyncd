// SPDX-License-Identifier: MPL-2.0
//
// tokenlib tokens and HAWK request authentication, as used between the FxA
// token server and the Sync storage endpoint.

#pragma once

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "errors.hpp"
#include "settings.hpp"

namespace ffsync::hawk {

struct Header {
  std::string id;
  std::string ts;
  std::string nonce;
  std::string mac;
  std::string ext;
  std::string hash;
};

[[nodiscard]] std::expected<Header, ApiError> parse_header(std::string_view value);

struct Payload {
  double expires = 0;
  std::string node;
  std::string salt;
  std::uint64_t uid = 0;
  std::string fxa_uid;
  std::string fxa_kid;
  std::string hashed_fxa_uid;
  std::string hashed_device_id;
  std::string tokenserver_origin = "rust";
};

struct MakeTokenPlaintext {
  std::string node;
  std::string fxa_kid;
  std::string fxa_uid;
  std::string hashed_device_id;
  std::string hashed_fxa_uid;
  std::uint64_t expires = 0;
  std::int64_t uid = 0;
  std::string tokenserver_origin = "rust";
};

struct Token {
  std::string id;
  std::string derived_secret;
};

[[nodiscard]] std::expected<Token, std::string> make_token(const MakeTokenPlaintext &plaintext,
                                                           std::string_view shared_secret);

[[nodiscard]] std::expected<Payload, ApiError> extract_payload(std::string_view id, std::string_view signing_secret,
                                                               std::optional<std::int64_t> expiry);

[[nodiscard]] std::expected<Payload, ApiError> authenticate(std::string_view header_value, std::string_view method,
                                                            std::string_view host, std::uint16_t port,
                                                            std::string_view resource, std::string_view master_secret,
                                                            std::int64_t now_seconds, std::int64_t leeway_seconds);

} // namespace ffsync::hawk

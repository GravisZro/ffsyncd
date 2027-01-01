// SPDX-License-Identifier: MPL-2.0

#include "hawk.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>

#include <nlohmann/json.hpp>

#include "codec.hpp"
#include "crypto.hpp"

namespace ffsync::hawk {

static constexpr std::string_view kSigningInfo = "services.mozilla.com/tokenlib/v1/signing";
static constexpr std::string_view kDerivePrefix = "services.mozilla.com/tokenlib/v1/derive/";
static constexpr std::string_view kPayloadPrefix = "hawk.1.payload\n";

static std::string to_lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

static std::string to_upper(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  return out;
}

static std::optional<std::int64_t> parse_int(std::string_view text) {
  std::int64_t value = 0;
  const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
  if (result.ec != std::errc{} || result.ptr != text.data() + text.size()) {
    return std::nullopt;
  }
  return value;
}

static std::string signing_key(std::string_view master_secret) {
  const auto key = crypto::hkdf_sha256(crypto::as_bytes(master_secret), {}, crypto::as_bytes(kSigningInfo));
  return std::string(crypto::as_string_view(key));
}

static std::string derive_secret(std::string_view master_secret, std::string_view id, std::string_view salt) {
  std::string info(kDerivePrefix);
  info += id;
  const auto derived =
      crypto::hkdf_sha256(crypto::as_bytes(master_secret), crypto::as_bytes(salt), crypto::as_bytes(info));
  return codec::base64url_encode(derived);
}

std::expected<Header, ApiError> parse_header(std::string_view value) {
  if (value.size() < 5 || value.substr(0, 5) != "Hawk ") {
    return std::unexpected(ApiError::unauthorized("missing \"Hawk \" prefix"));
  }

  Header header;
  std::string_view rest = value.substr(5);
  while (!rest.empty()) {
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t' || rest.front() == ',')) {
      rest.remove_prefix(1);
    }
    if (rest.empty()) {
      break;
    }
    const auto equals = rest.find('=');
    if (equals == std::string_view::npos) {
      return std::unexpected(ApiError::unauthorized("malformed Hawk header"));
    }
    const std::string key = to_lower(rest.substr(0, equals));
    rest.remove_prefix(equals + 1);

    std::string raw_value;
    if (!rest.empty() && rest.front() == '"') {
      // Quoted string with backslash escaping.
      std::string_view cursor = rest.substr(1);
      bool closed = false;
      while (!cursor.empty()) {
        const char c = cursor.front();
        cursor.remove_prefix(1);
        if (c == '\\' && !cursor.empty()) {
          raw_value.push_back(cursor.front());
          cursor.remove_prefix(1);
          continue;
        }
        if (c == '"') {
          closed = true;
          break;
        }
        raw_value.push_back(c);
      }
      if (!closed) {
        return std::unexpected(ApiError::unauthorized("unterminated Hawk value"));
      }
      rest = cursor;
    } else {
      const auto comma = rest.find(',');
      if (comma == std::string_view::npos) {
        raw_value = std::string(rest);
        rest = {};
      } else {
        raw_value = std::string(rest.substr(0, comma));
        rest.remove_prefix(comma);
      }
    }

    if (key == "id") {
      header.id = std::move(raw_value);
    } else if (key == "ts") {
      header.ts = std::move(raw_value);
    } else if (key == "nonce") {
      header.nonce = std::move(raw_value);
    } else if (key == "mac") {
      header.mac = std::move(raw_value);
    } else if (key == "ext") {
      header.ext = std::move(raw_value);
    } else if (key == "hash") {
      header.hash = std::move(raw_value);
    }
  }

  if (header.id.empty() || header.ts.empty() || header.nonce.empty() || header.mac.empty()) {
    return std::unexpected(ApiError::unauthorized("incomplete Hawk header"));
  }
  return header;
}

std::expected<Payload, ApiError> extract_payload(std::string_view id, std::string_view signing_secret,
                                                 std::optional<std::int64_t> expiry) {
  const auto decoded = codec::base64_decode(id);
  if (!decoded.has_value()) {
    return std::unexpected(ApiError::unauthorized("invalid id encoding"));
  }
  if (decoded->size() <= crypto::kSha256Length) {
    return std::unexpected(ApiError::unauthorized("id property is too short"));
  }

  const std::size_t payload_length = decoded->size() - crypto::kSha256Length;
  const std::span<const std::byte> payload_bytes(decoded->data(), payload_length);
  const std::span<const std::byte> signature(decoded->data() + payload_length, crypto::kSha256Length);

  const auto expected = crypto::hmac_sha256(signing_secret, payload_bytes);
  if (!crypto::constant_time_equal(expected, signature)) {
    return std::unexpected(ApiError::unauthorized("invalid signature"));
  }

  const auto document = nlohmann::json::parse(crypto::as_string_view(payload_bytes), nullptr, false);
  if (document.is_discarded() || !document.is_object()) {
    return std::unexpected(ApiError::unauthorized("invalid JSON in id property"));
  }

  Payload payload;
  if (!document.contains("expires") || !document["expires"].is_number() || !document.contains("node") ||
      !document["node"].is_string() || !document.contains("salt") || !document["salt"].is_string() ||
      !document.contains("uid") || !document["uid"].is_number_unsigned()) {
    return std::unexpected(ApiError::unauthorized("invalid id payload"));
  }
  payload.expires = document["expires"].get<double>();
  payload.node = document["node"].get<std::string>();
  payload.salt = document["salt"].get<std::string>();
  payload.uid = document["uid"].get<std::uint64_t>();
  payload.fxa_uid = document.value("fxa_uid", "");
  payload.fxa_kid = document.value("fxa_kid", "");
  payload.hashed_fxa_uid = document.value("hashed_fxa_uid", "");
  payload.hashed_device_id = document.value("hashed_device_id", "");
  payload.tokenserver_origin = document.value("tokenserver_origin", "purge_script");

  if (expiry.has_value() && *expiry != 0) {
    const auto rounded = static_cast<std::uint64_t>(std::llround(payload.expires));
    if (rounded <= static_cast<std::uint64_t>(*expiry)) {
      return std::unexpected(ApiError::unauthorized("expired payload"));
    }
  }
  return payload;
}

bool NonceCache::check_and_record(std::string_view id, std::string_view ts, std::string_view nonce,
                                  std::int64_t now_seconds, std::int64_t window_seconds) const {
  std::string key;
  key.reserve(id.size() + ts.size() + nonce.size() + 2);
  key.append(id);
  key.push_back('\0');
  key.append(ts);
  key.push_back('\0');
  key.append(nonce);

  const std::int64_t expires = now_seconds + window_seconds;
  std::lock_guard lock(m_mutex);
  if (m_seen.size() >= kMaxEntries) {
    for (auto iterator = m_seen.begin(); iterator != m_seen.end();) {
      if (iterator->second <= now_seconds) {
        iterator = m_seen.erase(iterator);
      } else {
        ++iterator;
      }
    }
    // Still full: evict a slice of the oldest entries rather than refusing new
    // requests, which would take HAWK authentication down for every user.
    for (std::size_t i = 0; m_seen.size() >= kMaxEntries && i < kMaxEntries / 8; ++i) {
      m_seen.erase(m_seen.begin());
    }
  }
  auto [iterator, inserted] = m_seen.emplace(std::move(key), expires);
  if (inserted) {
    return true;
  }
  if (iterator->second <= now_seconds) {
    iterator->second = expires;
    return true;
  }
  return false;
}

static bool payload_hash_matches(std::string_view hash, std::string_view content_type, std::string_view body) {
  std::string input;
  input.reserve(kPayloadPrefix.size() + content_type.size() + 1 + body.size());
  input.append(kPayloadPrefix);
  input.append(content_type);
  input.push_back('\n');
  input.append(body);
  const std::string expected = codec::base64_encode(crypto::sha256(input));
  return crypto::constant_time_equal(crypto::as_bytes(expected), crypto::as_bytes(hash));
}

bool verify_payload_hash(std::string_view hash, std::string_view content_type, std::string_view body) {
  if (hash.empty()) {
    return true;
  }
  if (payload_hash_matches(hash, content_type, body)) {
    return true;
  }
  // Some clients (for example the Rust `hawk` crate used by sync15) hash the body
  // without a content type. Accept that spelling as well so the integrity check
  // never rejects a well-formed client request.
  return !content_type.empty() && payload_hash_matches(hash, "", body);
}

std::expected<Payload, ApiError> authenticate(std::string_view header_value, std::string_view method,
                                              std::string_view host, std::uint16_t port, std::string_view resource,
                                              std::string_view master_secret, std::int64_t now_seconds,
                                              std::int64_t leeway_seconds, const NonceCache *nonce_cache,
                                              std::string_view content_type, std::string_view body) {
  auto header = parse_header(header_value);
  if (!header.has_value()) {
    return std::unexpected(header.error());
  }

  const std::string key = signing_key(master_secret);
  auto payload = extract_payload(header->id, key, now_seconds);
  if (!payload.has_value()) {
    return std::unexpected(payload.error());
  }

  const auto timestamp = parse_int(header->ts);
  if (!timestamp.has_value() || *timestamp > now_seconds + leeway_seconds ||
      *timestamp < now_seconds - leeway_seconds) {
    return std::unexpected(ApiError::unauthorized("stale timestamp"));
  }

  std::string normalized = "hawk.1.header\n";
  normalized += header->ts;
  normalized += '\n';
  normalized += header->nonce;
  normalized += '\n';
  normalized += to_upper(method);
  normalized += '\n';
  normalized += resource;
  normalized += '\n';
  normalized += to_lower(host);
  normalized += '\n';
  normalized += std::to_string(port);
  normalized += '\n';
  normalized += header->hash;
  normalized += '\n';
  normalized += header->ext;
  normalized += '\n';

  const std::string secret = derive_secret(master_secret, header->id, payload->salt);
  const auto mac = crypto::hmac_sha256(secret, normalized);
  const auto actual = codec::base64_decode(header->mac);
  if (!actual.has_value() || !crypto::constant_time_equal(mac, *actual)) {
    return std::unexpected(ApiError::unauthorized("invalid mac"));
  }
  if (!verify_payload_hash(header->hash, content_type, body)) {
    return std::unexpected(ApiError::unauthorized("invalid payload hash"));
  }
  if (nonce_cache != nullptr &&
      !nonce_cache->check_and_record(header->id, header->ts, header->nonce, now_seconds, leeway_seconds)) {
    return std::unexpected(ApiError::unauthorized("replayed nonce"));
  }
  return payload;
}

std::expected<Token, std::string> make_token(const MakeTokenPlaintext &plaintext, std::string_view shared_secret) {
  try {
    const auto salt_bytes = crypto::random_bytes(3);
    const std::string salt = codec::hex_encode(salt_bytes);

    nlohmann::ordered_json document;
    document["node"] = plaintext.node;
    document["fxa_kid"] = plaintext.fxa_kid;
    document["fxa_uid"] = plaintext.fxa_uid;
    document["hashed_device_id"] = plaintext.hashed_device_id;
    document["hashed_fxa_uid"] = plaintext.hashed_fxa_uid;
    document["expires"] = plaintext.expires;
    document["uid"] = plaintext.uid;
    document["tokenserver_origin"] = plaintext.tokenserver_origin;
    document["salt"] = salt;

    const std::string serialized = document.dump();
    const std::string hmac_key = signing_key(shared_secret);
    const auto signature = crypto::hmac_sha256(hmac_key, crypto::as_bytes(serialized));

    std::vector<std::byte> token_bytes;
    token_bytes.insert(token_bytes.end(), crypto::as_bytes(serialized).begin(), crypto::as_bytes(serialized).end());
    token_bytes.insert(token_bytes.end(), signature.begin(), signature.end());

    const std::string id = codec::base64url_encode(token_bytes);
    const std::string secret = derive_secret(shared_secret, id, salt);
    return Token{.id = id, .derived_secret = secret};
  } catch (const std::exception &error) {
    return std::unexpected(std::string("token generation failed: ") + error.what());
  }
}

} // namespace ffsync::hawk

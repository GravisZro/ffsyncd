// SPDX-License-Identifier: MPL-2.0
//
// Cryptographic primitives used by FxA-compatible OAuth, scoped-keys JWE and
// tokenlib/HAWK credentials. All primitives come from OpenSSL libcrypto; the
// HKDF construction is implemented here so the exact key schedules are visible.

#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ffsync::crypto {

using Bytes = std::vector<std::byte>;

inline constexpr std::size_t kSha256Length = 32;

[[nodiscard]] Bytes sha256(std::span<const std::byte> data);
[[nodiscard]] Bytes sha256(std::string_view data);

[[nodiscard]] Bytes hmac_sha256(std::span<const std::byte> key,
                                std::span<const std::byte> data);
[[nodiscard]] Bytes hmac_sha256(std::string_view key, std::string_view data);
[[nodiscard]] Bytes hmac_sha256(std::string_view key,
                                std::span<const std::byte> data);

// HKDF-SHA256 (RFC 5869) with an optional salt.
[[nodiscard]] Bytes hkdf_sha256(std::span<const std::byte> ikm,
                                std::span<const std::byte> salt,
                                std::span<const std::byte> info,
                                std::size_t length = kSha256Length);

[[nodiscard]] bool constant_time_equal(std::span<const std::byte> lhs,
                                       std::span<const std::byte> rhs);

[[nodiscard]] Bytes random_bytes(std::size_t length);

[[nodiscard]] std::string sha256_hex(std::string_view data);
[[nodiscard]] std::string hmac_sha256_hex(std::string_view key, std::string_view data);

[[nodiscard]] std::span<const std::byte> as_bytes(std::string_view text);
[[nodiscard]] std::string_view as_string_view(std::span<const std::byte> bytes);

}  // namespace ffsync::crypto

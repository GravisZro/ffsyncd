// SPDX-License-Identifier: MPL-2.0
//
// Base64 codec.
//
// Batch identifiers and HTTP Basic credentials both use the standard alphabet
// with padding. Decoding tolerates missing padding.

#pragma once

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ffsync::codec {

using Bytes = std::vector<std::byte>;

// Standard alphabet ("+/"), padded.
[[nodiscard]] std::string base64_encode(std::span<const std::byte> data);

// URL-safe alphabet ("-_"), padded.
[[nodiscard]] std::string base64url_encode(std::span<const std::byte> data);

// URL-safe alphabet without trailing '=' padding (the form Firefox expects
// for PKCE challenges and scoped-key JWKs).
[[nodiscard]] std::string base64url_encode_nopad(std::span<const std::byte> data);

// Padding is optional but, when present, must be correct. Returns std::nullopt
// for any malformed input. Accepts both alphabets.
[[nodiscard]] std::optional<Bytes> base64_decode(std::string_view text);

// Lower-case hexadecimal.
[[nodiscard]] std::string hex_encode(std::span<const std::byte> data);

// Accepts upper- or lower-case hexadecimal. Requires an even number of digits.
[[nodiscard]] std::optional<Bytes> hex_decode(std::string_view text);

}  // namespace ffsync::codec

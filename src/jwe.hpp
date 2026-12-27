// SPDX-License-Identifier: MPL-2.0
//
// The JWE subset used by FxA scoped keys: alg=ECDH-ES, enc=A256GCM, compact
// serialization with an ephemeral P-256 key in the header. This matches the
// implementation Firefox uses to decrypt `keys_jwe`.

#pragma once

#include <expected>
#include <string>
#include <string_view>

namespace ffsync::jwe {

struct KeyPairJwks {
  std::string public_jwk;
  std::string private_jwk;
};

// Generate a P-256 key pair, both halves serialized as JWK JSON.
[[nodiscard]] std::expected<KeyPairJwks, std::string> generate_keypair();

// Encrypt `plaintext` to a peer public JWK (the `keys_jwk` sent by Firefox).
// The input is JWK JSON (already base64url-decoded by the caller).
[[nodiscard]] std::expected<std::string, std::string> encrypt(std::string_view public_jwk_json,
                                                              std::string_view plaintext);

// Decrypt a compact JWE with a private JWK. Used by tests to verify the output
// exactly as Firefox would.
[[nodiscard]] std::expected<std::string, std::string> decrypt(std::string_view compact_jwe,
                                                              std::string_view private_jwk_json);

} // namespace ffsync::jwe

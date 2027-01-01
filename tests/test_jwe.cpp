// SPDX-License-Identifier: MPL-2.0

#include <string>

#include "codec.hpp"
#include "crypto.hpp"
#include "jwe.hpp"
#include "test_harness.hpp"

using namespace ffsync;

SYNC_TEST(jwe, roundtrip) {
  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());

  const std::string plaintext = R"({"scope":{"k":"abc","kid":"1-x"}})";
  auto compact = jwe::encrypt(keypair->public_jwk, plaintext);
  CHECK(compact.has_value());

  auto decrypted = jwe::decrypt(*compact, keypair->private_jwk);
  CHECK(decrypted.has_value());
  CHECK_EQ(*decrypted, plaintext);
}

SYNC_TEST(jwe, compact_serialization_is_unpadded_base64url) {
  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());
  CHECK_EQ(keypair->public_jwk.find('='), std::string::npos);
  CHECK_EQ(keypair->private_jwk.find('='), std::string::npos);

  auto compact = jwe::encrypt(keypair->public_jwk, "secret");
  CHECK(compact.has_value());
  // Mozilla's jwcrypto decodes JWE segments with URL_SAFE_NO_PAD, which
  // rejects trailing '=' padding.
  CHECK_EQ(compact->find('='), std::string::npos);
  CHECK_EQ(compact->find('+'), std::string::npos);
  CHECK_EQ(compact->find('/'), std::string::npos);
}

SYNC_TEST(jwe, tampering_is_rejected) {
  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());
  auto compact = jwe::encrypt(keypair->public_jwk, "secret");
  CHECK(compact.has_value());

  std::string tampered = *compact;
  // Flip a character in the authentication tag. The first character of the
  // last segment always changes the decoded bytes; flipping the final
  // base64 character can leave the decoded bytes unchanged because of
  // unused padding bits.
  const auto tag_start = tampered.rfind('.');
  CHECK(tag_start != std::string::npos);
  char &first_tag_char = tampered[tag_start + 1];
  first_tag_char = first_tag_char == 'A' ? 'B' : 'A';
  CHECK(!jwe::decrypt(tampered, keypair->private_jwk).has_value());
}

SYNC_TEST(jwe, wrong_key_is_rejected) {
  auto keypair = jwe::generate_keypair();
  auto other = jwe::generate_keypair();
  CHECK(keypair.has_value());
  CHECK(other.has_value());

  auto compact = jwe::encrypt(keypair->public_jwk, "secret");
  CHECK(compact.has_value());
  CHECK(!jwe::decrypt(*compact, other->private_jwk).has_value());
}

SYNC_TEST(jwe, empty_plaintext_roundtrip) {
  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());

  auto compact = jwe::encrypt(keypair->public_jwk, "");
  CHECK(compact.has_value());

  auto decrypted = jwe::decrypt(*compact, keypair->private_jwk);
  CHECK(decrypted.has_value());
  CHECK_EQ(*decrypted, std::string());
}

SYNC_TEST(jwe, empty_ciphertext_is_rejected) {
  auto keypair = jwe::generate_keypair();
  CHECK(keypair.has_value());
  auto compact = jwe::encrypt(keypair->public_jwk, "x");
  CHECK(compact.has_value());

  // header .. iv . ciphertext . tag -> header .. iv .. tag
  const auto first = compact->find('.');
  const auto second = compact->find('.', first + 1);
  const auto third = compact->find('.', second + 1);
  const auto fourth = compact->find('.', third + 1);
  CHECK(fourth != std::string::npos);
  const std::string tampered = compact->substr(0, third + 1) + compact->substr(fourth);
  CHECK(!jwe::decrypt(tampered, keypair->private_jwk).has_value());
}

SYNC_TEST(jwe, malformed_input_is_rejected) {
  CHECK(!jwe::encrypt("not a jwk", "x").has_value());
  CHECK(!jwe::decrypt("a.b.c", "{}").has_value());
}

SYNC_TEST(jwe, non_string_jwk_members_are_rejected_without_throwing) {
  const std::string bad_kty =
      R"({"kty":5,"crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})";
  const std::string bad_crv =
      R"({"kty":"EC","crv":5,"x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})";
  bool threw = false;
  try {
    CHECK(!jwe::encrypt(bad_kty, "{}").has_value());
    CHECK(!jwe::encrypt(bad_crv, "{}").has_value());
  } catch (const std::exception &) {
    threw = true;
  }
  CHECK(!threw);

  // A compact JWE whose header has non-string alg/enc members must also fail
  // cleanly rather than throwing.
  const std::string header = R"({"alg":5,"enc":"A256GCM","epk":{}})";
  const std::string iv = codec::base64url_encode_nopad(crypto::Bytes(12));
  const std::string tag = codec::base64url_encode_nopad(crypto::Bytes(16));
  const std::string compact =
      codec::base64url_encode_nopad(crypto::as_bytes(header)) + ".." + iv + "." + "." + tag;
  threw = false;
  try {
    CHECK(!jwe::decrypt(compact, R"({"d":"AQ","x":5,"y":6})").has_value());
  } catch (const std::exception &) {
    threw = true;
  }
  CHECK(!threw);
}

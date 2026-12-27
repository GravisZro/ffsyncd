// SPDX-License-Identifier: MPL-2.0

#include <cstddef>
#include <string>
#include <vector>

#include "ffsync/codec.hpp"
#include "ffsync/crypto.hpp"
#include "test_harness.hpp"

using namespace ffsync;

namespace {

crypto::Bytes hex(std::string_view text) {
    auto decoded = codec::hex_decode(text);
    CHECK(decoded.has_value());
    return *decoded;
}

}  // namespace

SYNC_TEST(crypto, sha256_known_vector) {
    CHECK_EQ(crypto::sha256_hex("abc"),
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

SYNC_TEST(crypto, hmac_sha256_rfc4231_case2) {
    CHECK_EQ(crypto::hmac_sha256_hex("Jefe", "what do ya want for nothing?"),
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

SYNC_TEST(crypto, hkdf_sha256_rfc5869_case1) {
    const auto ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const auto salt = hex("000102030405060708090a0b0c");
    const auto info = hex("f0f1f2f3f4f5f6f7f8f9");
    const auto okm = crypto::hkdf_sha256(ikm, salt, info, 42);
    CHECK_EQ(codec::hex_encode(okm),
             "3cb25f25faacd57a90434f64d0362f2a"
             "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
             "34007208d5b887185865");
}

SYNC_TEST(crypto, constant_time_equal) {
    const auto lhs = crypto::as_bytes("abcdef");
    CHECK(crypto::constant_time_equal(lhs, crypto::as_bytes("abcdef")));
    CHECK(!crypto::constant_time_equal(lhs, crypto::as_bytes("abcdeg")));
    CHECK(!crypto::constant_time_equal(lhs, crypto::as_bytes("abcde")));
}

SYNC_TEST(crypto, random_bytes_vary) {
    const auto first = crypto::random_bytes(32);
    const auto second = crypto::random_bytes(32);
    CHECK_EQ(first.size(), std::size_t{32});
    CHECK(!crypto::constant_time_equal(first, second));
}

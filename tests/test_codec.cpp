// SPDX-License-Identifier: MPL-2.0

#include <cstddef>
#include <string>

#include "ffsync/codec.hpp"
#include "test_harness.hpp"

using namespace ffsync;

namespace {

codec::Bytes bytes_of(std::string_view text) {
    codec::Bytes bytes;
    for (const char c : text) {
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    return bytes;
}

std::string text_of(const codec::Bytes& bytes) {
    std::string text;
    for (const std::byte b : bytes) {
        text.push_back(static_cast<char>(std::to_integer<unsigned char>(b)));
    }
    return text;
}

}  // namespace

SYNC_TEST(codec, base64_rfc4648_vectors) {
    CHECK_EQ(codec::base64_encode(bytes_of("")), "");
    CHECK_EQ(codec::base64_encode(bytes_of("f")), "Zg==");
    CHECK_EQ(codec::base64_encode(bytes_of("fo")), "Zm8=");
    CHECK_EQ(codec::base64_encode(bytes_of("foo")), "Zm9v");
    CHECK_EQ(codec::base64_encode(bytes_of("foob")), "Zm9vYg==");
    CHECK_EQ(codec::base64_encode(bytes_of("fooba")), "Zm9vYmE=");
    CHECK_EQ(codec::base64_encode(bytes_of("foobar")), "Zm9vYmFy");
}

SYNC_TEST(codec, base64_roundtrip) {
    const codec::Bytes raw{std::byte{0x00}, std::byte{0x7F}, std::byte{0xFF}};
    const std::string encoded = codec::base64_encode(raw);
    const auto decoded = codec::base64_decode(encoded);
    CHECK(decoded.has_value());
    CHECK_EQ(text_of(*decoded), text_of(raw));
}

SYNC_TEST(codec, base64_accepts_missing_padding) {
    const auto decoded = codec::base64_decode("Zm9vYmE");
    CHECK(decoded.has_value());
    CHECK_EQ(text_of(*decoded), "fooba");
}

SYNC_TEST(codec, base64_rejects_malformed) {
    CHECK(!codec::base64_decode("a").has_value());
    CHECK(!codec::base64_decode("====").has_value());
    CHECK(!codec::base64_decode("Zg===").has_value());
    CHECK(!codec::base64_decode("Z!==").has_value());
    CHECK(!codec::base64_decode("Zm9v*==").has_value());
}

// SPDX-License-Identifier: MPL-2.0

#include "ffsync/codec.hpp"

#include <array>
#include <cstdint>

namespace ffsync::codec {
namespace {

constexpr std::string_view kAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr std::string_view kUrlAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

constexpr std::array<std::int8_t, 256> make_decode_table() {
    std::array<std::int8_t, 256> table{};
    for (std::size_t i = 0; i < table.size(); ++i) {
        table[i] = -1;
    }
    for (std::size_t i = 0; i < kAlphabet.size(); ++i) {
        const auto c = static_cast<unsigned char>(kAlphabet[i]);
        table[c] = static_cast<std::int8_t>(i);
    }
    table[static_cast<unsigned char>('-')] = 62;
    table[static_cast<unsigned char>('_')] = 63;
    return table;
}

constexpr std::array<std::int8_t, 256> kDecodeTable = make_decode_table();

std::string encode_with(std::span<const std::byte> data, std::string_view alphabet) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);

    std::size_t i = 0;
    for (; i + 3 <= data.size(); i += 3) {
        const auto b0 = static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[i]));
        const auto b1 = static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[i + 1]));
        const auto b2 = static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[i + 2]));
        const std::uint32_t triple = (b0 << 16U) | (b1 << 8U) | b2;
        out.push_back(alphabet[(triple >> 18U) & 0x3FU]);
        out.push_back(alphabet[(triple >> 12U) & 0x3FU]);
        out.push_back(alphabet[(triple >> 6U) & 0x3FU]);
        out.push_back(alphabet[triple & 0x3FU]);
    }

    const std::size_t remaining = data.size() - i;
    if (remaining == 1) {
        const auto b0 = static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[i]));
        const std::uint32_t triple = b0 << 16U;
        out.push_back(alphabet[(triple >> 18U) & 0x3FU]);
        out.push_back(alphabet[(triple >> 12U) & 0x3FU]);
        out.push_back('=');
        out.push_back('=');
    } else if (remaining == 2) {
        const auto b0 = static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[i]));
        const auto b1 = static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[i + 1]));
        const std::uint32_t triple = (b0 << 16U) | (b1 << 8U);
        out.push_back(alphabet[(triple >> 18U) & 0x3FU]);
        out.push_back(alphabet[(triple >> 12U) & 0x3FU]);
        out.push_back(alphabet[(triple >> 6U) & 0x3FU]);
        out.push_back('=');
    }

    return out;
}

}  // namespace

std::string base64_encode(std::span<const std::byte> data) {
    return encode_with(data, kAlphabet);
}

std::string base64url_encode(std::span<const std::byte> data) {
    return encode_with(data, kUrlAlphabet);
}

std::string base64url_encode_nopad(std::span<const std::byte> data) {
    std::string out = encode_with(data, kUrlAlphabet);
    while (!out.empty() && out.back() == '=') {
        out.pop_back();
    }
    return out;
}

std::optional<Bytes> base64_decode(std::string_view text) {
    // Strip trailing padding, but reject padding anywhere else.
    std::size_t length = text.size();
    std::size_t padding = 0;
    while (length > 0 && text[length - 1] == '=') {
        --length;
        ++padding;
    }
    if (padding > 2) {
        return std::nullopt;
    }
    if (length % 4 == 1) {
        // A single leftover character cannot encode a byte.
        return std::nullopt;
    }
    if (padding != 0 && (length + padding) % 4 != 0) {
        return std::nullopt;
    }

    Bytes out;
    out.reserve((length / 4) * 3 + 2);

    std::uint32_t buffer = 0;
    int bits = 0;
    for (std::size_t i = 0; i < length; ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        const std::int8_t value = kDecodeTable[c];
        if (value < 0) {
            return std::nullopt;
        }
        buffer = (buffer << 6U) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::byte>((buffer >> static_cast<unsigned>(bits)) & 0xFFU));
        }
    }

    return out;
}

std::string hex_encode(std::span<const std::byte> data) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (const std::byte byte : data) {
        const auto value = std::to_integer<unsigned char>(byte);
        out.push_back(kDigits[value >> 4U]);
        out.push_back(kDigits[value & 0x0FU]);
    }
    return out;
}

std::optional<Bytes> hex_decode(std::string_view text) {
    if (text.size() % 2 != 0) {
        return std::nullopt;
    }
    const auto nibble = [](char c) -> std::int8_t {
        if (c >= '0' && c <= '9') {
            return static_cast<std::int8_t>(c - '0');
        }
        if (c >= 'a' && c <= 'f') {
            return static_cast<std::int8_t>(c - 'a' + 10);
        }
        if (c >= 'A' && c <= 'F') {
            return static_cast<std::int8_t>(c - 'A' + 10);
        }
        return -1;
    };

    Bytes out;
    out.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const std::int8_t high = nibble(text[i]);
        const std::int8_t low = nibble(text[i + 1]);
        if (high < 0 || low < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<std::byte>((high << 4) | low));
    }
    return out;
}

}  // namespace ffsync::codec

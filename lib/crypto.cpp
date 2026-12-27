// SPDX-License-Identifier: MPL-2.0

#include "ffsync/crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <cstdint>
#include <stdexcept>

#include "ffsync/codec.hpp"

namespace ffsync::crypto {
namespace {

[[noreturn]] void fail(const char* what) {
    throw std::runtime_error(std::string("crypto failure: ") + what);
}

class MacContext {
  public:
    explicit MacContext(std::span<const std::byte> key) {
        mac_ = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
        if (mac_ == nullptr) {
            fail("EVP_MAC_fetch");
        }
        ctx_ = EVP_MAC_CTX_new(mac_);
        if (ctx_ == nullptr) {
            EVP_MAC_free(mac_);
            fail("EVP_MAC_CTX_new");
        }
        std::array<OSSL_PARAM, 2> params{
            OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                             const_cast<char*>("SHA256"), 0),
            OSSL_PARAM_construct_end(),
        };
        if (EVP_MAC_init(ctx_, reinterpret_cast<const unsigned char*>(key.data()),
                         key.size(), params.data()) != 1) {
            EVP_MAC_CTX_free(ctx_);
            EVP_MAC_free(mac_);
            fail("EVP_MAC_init");
        }
    }

    MacContext(const MacContext&) = delete;
    MacContext& operator=(const MacContext&) = delete;

    ~MacContext() {
        EVP_MAC_CTX_free(ctx_);
        EVP_MAC_free(mac_);
    }

    void update(std::span<const std::byte> data) {
        if (EVP_MAC_update(ctx_, reinterpret_cast<const unsigned char*>(data.data()),
                           data.size()) != 1) {
            fail("EVP_MAC_update");
        }
    }

    Bytes final() {
        Bytes out(kSha256Length);
        std::size_t written = 0;
        if (EVP_MAC_final(ctx_, reinterpret_cast<unsigned char*>(out.data()), &written,
                          out.size()) != 1 ||
            written != kSha256Length) {
            fail("EVP_MAC_final");
        }
        return out;
    }

  private:
    EVP_MAC* mac_ = nullptr;
    EVP_MAC_CTX* ctx_ = nullptr;
};

}  // namespace

std::span<const std::byte> as_bytes(std::string_view text) {
    return {reinterpret_cast<const std::byte*>(text.data()), text.size()};
}

std::string_view as_string_view(std::span<const std::byte> bytes) {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

Bytes sha256(std::span<const std::byte> data) {
    Bytes out(kSha256Length);
    unsigned int written = 0;
    if (EVP_Digest(data.data(), data.size(),
                   reinterpret_cast<unsigned char*>(out.data()), &written,
                   EVP_sha256(), nullptr) != 1 ||
        written != kSha256Length) {
        fail("EVP_Digest");
    }
    return out;
}

Bytes sha256(std::string_view data) {
    return sha256(as_bytes(data));
}

Bytes hmac_sha256(std::span<const std::byte> key, std::span<const std::byte> data) {
    MacContext context(key);
    context.update(data);
    return context.final();
}

Bytes hmac_sha256(std::string_view key, std::string_view data) {
    return hmac_sha256(as_bytes(key), as_bytes(data));
}

Bytes hmac_sha256(std::string_view key, std::span<const std::byte> data) {
    return hmac_sha256(as_bytes(key), data);
}

Bytes hkdf_sha256(std::span<const std::byte> ikm, std::span<const std::byte> salt,
                  std::span<const std::byte> info, std::size_t length) {
    if (length > 255 * kSha256Length) {
        throw std::invalid_argument("hkdf output length too large");
    }

    std::array<std::byte, kSha256Length> zero_salt{};
    const std::span<const std::byte> effective_salt =
        salt.empty() ? std::span<const std::byte>(zero_salt) : salt;
    const Bytes prk = hmac_sha256(effective_salt, ikm);

    Bytes out;
    out.reserve(length);
    Bytes previous;
    std::uint8_t counter = 1;
    while (out.size() < length) {
        MacContext context(prk);
        context.update(previous);
        context.update(info);
        const std::byte counter_byte = static_cast<std::byte>(counter);
        context.update(std::span<const std::byte>(&counter_byte, 1));
        previous = context.final();

        const std::size_t remaining = length - out.size();
        const std::size_t take = remaining < previous.size() ? remaining : previous.size();
        out.insert(out.end(), previous.begin(),
                   previous.begin() + static_cast<std::ptrdiff_t>(take));
        ++counter;
    }
    return out;
}

bool constant_time_equal(std::span<const std::byte> lhs,
                         std::span<const std::byte> rhs) {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    unsigned int difference = 0;
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        difference |= static_cast<unsigned char>(lhs[i]) ^
                      static_cast<unsigned char>(rhs[i]);
    }
    return difference == 0;
}

Bytes random_bytes(std::size_t length) {
    Bytes out(length);
    if (length != 0 &&
        RAND_bytes(reinterpret_cast<unsigned char*>(out.data()),
                   static_cast<int>(length)) != 1) {
        fail("RAND_bytes");
    }
    return out;
}

std::string sha256_hex(std::string_view data) {
    return codec::hex_encode(sha256(data));
}

std::string hmac_sha256_hex(std::string_view key, std::string_view data) {
    return codec::hex_encode(hmac_sha256(key, data));
}

}  // namespace ffsync::crypto

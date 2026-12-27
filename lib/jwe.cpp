// SPDX-License-Identifier: MPL-2.0

#include "ffsync/jwe.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "ffsync/codec.hpp"
#include "ffsync/crypto.hpp"

namespace ffsync::jwe {
namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using BldPtr = std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)>;
using ParamPtr = std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)>;
using BnPtr = std::unique_ptr<BIGNUM, decltype(&BN_free)>;

constexpr std::string_view kCurve = "P-256";
constexpr std::string_view kGroup = "prime256v1";
constexpr std::size_t kIvLength = 12;
constexpr std::size_t kTagLength = 16;

struct PublicKey {
    crypto::Bytes x;
    crypto::Bytes y;
};

std::expected<crypto::Bytes, std::string> decode_b64(std::string_view text,
                                                     std::string_view what) {
    auto decoded = codec::base64_decode(text);
    if (!decoded.has_value()) {
        return std::unexpected("invalid base64 in " + std::string(what));
    }
    return *decoded;
}

std::expected<PublicKey, std::string> parse_public_jwk(std::string_view json) {
    const auto document = nlohmann::json::parse(json, nullptr, false);
    if (document.is_discarded() || !document.is_object()) {
        return std::unexpected("invalid JWK");
    }
    if (document.value("kty", "") != "EC" || document.value("crv", "") != kCurve) {
        return std::unexpected("unsupported JWK");
    }
    if (!document.contains("x") || !document.contains("y") ||
        !document["x"].is_string() || !document["y"].is_string()) {
        return std::unexpected("invalid JWK coordinates");
    }
    auto x = decode_b64(document["x"].get<std::string>(), "JWK x");
    auto y = decode_b64(document["y"].get<std::string>(), "JWK y");
    if (!x.has_value()) {
        return std::unexpected(x.error());
    }
    if (!y.has_value()) {
        return std::unexpected(y.error());
    }
    if (x->size() != 32 || y->size() != 32) {
        return std::unexpected("invalid P-256 coordinate length");
    }
    return PublicKey{.x = std::move(*x), .y = std::move(*y)};
}

std::expected<PkeyPtr, std::string> import_public_key(const PublicKey& key) {
    std::array<unsigned char, 65> point{};
    point[0] = 0x04;
    std::memcpy(point.data() + 1, key.x.data(), 32);
    std::memcpy(point.data() + 33, key.y.data(), 32);

    BldPtr builder(OSSL_PARAM_BLD_new(), &OSSL_PARAM_BLD_free);
    if (!builder) {
        return std::unexpected("OSSL_PARAM_BLD_new failed");
    }
    if (OSSL_PARAM_BLD_push_utf8_string(builder.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                        const_cast<char*>(kGroup.data()), 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(builder.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                         point.data(), point.size()) != 1) {
        return std::unexpected("failed to build EC public key parameters");
    }
    ParamPtr params(OSSL_PARAM_BLD_to_param(builder.get()), &OSSL_PARAM_free);
    if (!params) {
        return std::unexpected("OSSL_PARAM_BLD_to_param failed");
    }

    PkeyCtxPtr context(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr),
                       &EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_fromdata_init(context.get()) != 1) {
        return std::unexpected("EVP_PKEY_fromdata_init failed");
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_fromdata(context.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
        return std::unexpected("EVP_PKEY_fromdata failed");
    }
    return PkeyPtr(raw, &EVP_PKEY_free);
}

std::expected<crypto::Bytes, std::string> derive_key(EVP_PKEY* private_key,
                                                     EVP_PKEY* peer_key) {
    PkeyCtxPtr context(EVP_PKEY_CTX_new(private_key, nullptr), &EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_derive_init(context.get()) != 1 ||
        EVP_PKEY_derive_set_peer(context.get(), peer_key) != 1) {
        return std::unexpected("ECDH setup failed");
    }
    std::size_t length = 0;
    if (EVP_PKEY_derive(context.get(), nullptr, &length) != 1) {
        return std::unexpected("ECDH size query failed");
    }
    crypto::Bytes shared(length);
    if (EVP_PKEY_derive(context.get(), reinterpret_cast<unsigned char*>(shared.data()),
                        &length) != 1) {
        return std::unexpected("ECDH derive failed");
    }
    shared.resize(length);

    // NIST Concat KDF specialized to the JWA ECDH-ES parameters:
    //   SHA-256(00000001 || Z || 00000007"A256GCM" || 00000000 || 00000000 || 00000100)
    crypto::Bytes input;
    input.reserve(4 + shared.size() + 4 + 7 + 4 + 4 + 4);
    const auto append_u32 = [&input](std::uint32_t value) {
        input.push_back(static_cast<std::byte>((value >> 24U) & 0xFFU));
        input.push_back(static_cast<std::byte>((value >> 16U) & 0xFFU));
        input.push_back(static_cast<std::byte>((value >> 8U) & 0xFFU));
        input.push_back(static_cast<std::byte>(value & 0xFFU));
    };
    append_u32(1);
    input.insert(input.end(), shared.begin(), shared.end());
    append_u32(7);
    const std::string_view algorithm = "A256GCM";
    input.insert(input.end(), crypto::as_bytes(algorithm).begin(),
                 crypto::as_bytes(algorithm).end());
    append_u32(0);
    append_u32(0);
    append_u32(256);
    return crypto::sha256(input);
}

std::expected<crypto::Bytes, std::string> aes_gcm_encrypt(
    std::span<const std::byte> key, std::span<const std::byte> iv,
    std::span<const std::byte> aad, std::string_view plaintext,
    crypto::Bytes& tag) {
    CipherCtxPtr context(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!context || EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr,
                                       nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(iv.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(context.get(), nullptr, nullptr,
                           reinterpret_cast<const unsigned char*>(key.data()),
                           reinterpret_cast<const unsigned char*>(iv.data())) != 1) {
        return std::unexpected("AES-GCM setup failed");
    }

    int written = 0;
    if (!aad.empty() &&
        EVP_EncryptUpdate(context.get(), nullptr, &written,
                          reinterpret_cast<const unsigned char*>(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
        return std::unexpected("AES-GCM AAD failed");
    }

    crypto::Bytes ciphertext(plaintext.size());
    if (!plaintext.empty() &&
        EVP_EncryptUpdate(context.get(),
                          reinterpret_cast<unsigned char*>(ciphertext.data()), &written,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
        return std::unexpected("AES-GCM encrypt failed");
    }
    int final_written = 0;
    if (EVP_EncryptFinal_ex(context.get(),
                            reinterpret_cast<unsigned char*>(ciphertext.data()) + written,
                            &final_written) != 1) {
        return std::unexpected("AES-GCM final failed");
    }
    ciphertext.resize(static_cast<std::size_t>(written + final_written));

    tag.resize(kTagLength);
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(tag.size()), tag.data()) != 1) {
        return std::unexpected("AES-GCM tag failed");
    }
    return ciphertext;
}

std::expected<std::string, std::string> aes_gcm_decrypt(
    std::span<const std::byte> key, std::span<const std::byte> iv,
    std::span<const std::byte> aad, std::span<const std::byte> ciphertext,
    std::span<const std::byte> tag) {
    CipherCtxPtr context(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!context || EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr,
                                       nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(iv.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr,
                           reinterpret_cast<const unsigned char*>(key.data()),
                           reinterpret_cast<const unsigned char*>(iv.data())) != 1) {
        return std::unexpected("AES-GCM setup failed");
    }
    int written = 0;
    if (!aad.empty() &&
        EVP_DecryptUpdate(context.get(), nullptr, &written,
                          reinterpret_cast<const unsigned char*>(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
        return std::unexpected("AES-GCM AAD failed");
    }
    std::string plaintext(ciphertext.size(), '\0');
    if (!ciphertext.empty() &&
        EVP_DecryptUpdate(context.get(),
                          reinterpret_cast<unsigned char*>(plaintext.data()), &written,
                          reinterpret_cast<const unsigned char*>(ciphertext.data()),
                          static_cast<int>(ciphertext.size())) != 1) {
        return std::unexpected("AES-GCM decrypt failed");
    }
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(tag.size()),
                            const_cast<std::byte*>(tag.data())) != 1) {
        return std::unexpected("AES-GCM tag failed");
    }
    int final_written = 0;
    if (EVP_DecryptFinal_ex(
            context.get(),
            reinterpret_cast<unsigned char*>(plaintext.data()) + written,
            &final_written) != 1) {
        return std::unexpected("JWE authentication failed");
    }
    plaintext.resize(static_cast<std::size_t>(written + final_written));
    return plaintext;
}

std::string make_public_jwk_json(std::span<const std::byte> x, std::span<const std::byte> y) {
    return nlohmann::json{{"crv", std::string(kCurve)},
                          {"kty", "EC"},
                          {"x", codec::base64url_encode_nopad(x)},
                          {"y", codec::base64url_encode_nopad(y)}}
        .dump();
}

}  // namespace

std::expected<KeyPairJwks, std::string> generate_keypair() {
    EVP_PKEY* raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC",
                                      std::string(kCurve).c_str());
    if (raw == nullptr) {
        return std::unexpected("EC keygen failed");
    }
    PkeyPtr key(raw, &EVP_PKEY_free);

    std::array<unsigned char, 65> point{};
    std::size_t point_length = 0;
    if (EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                        point.data(), point.size(),
                                        &point_length) != 1 ||
        point_length != point.size()) {
        return std::unexpected("failed to export public key");
    }

    BIGNUM* private_raw = nullptr;
    if (EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_PRIV_KEY, &private_raw) != 1) {
        return std::unexpected("failed to export private key");
    }
    BnPtr private_bn(private_raw, &BN_free);
    crypto::Bytes private_bytes(static_cast<std::size_t>(BN_num_bytes(private_bn.get())));
    BN_bn2bin(private_bn.get(),
              reinterpret_cast<unsigned char*>(private_bytes.data()));

    const std::span<const std::byte> x(
        reinterpret_cast<const std::byte*>(point.data() + 1), 32);
    const std::span<const std::byte> y(
        reinterpret_cast<const std::byte*>(point.data() + 33), 32);
    return KeyPairJwks{
        .public_jwk = make_public_jwk_json(x, y),
        .private_jwk = nlohmann::json{{"crv", std::string(kCurve)},
                                      {"kty", "EC"},
                                      {"x", codec::base64url_encode_nopad(x)},
                                      {"y", codec::base64url_encode_nopad(y)},
                                      {"d", codec::base64url_encode_nopad(private_bytes)}}
                           .dump(),
    };
}

std::expected<std::string, std::string> encrypt(std::string_view public_jwk_json,
                                               std::string_view plaintext) {
    auto peer = parse_public_jwk(public_jwk_json);
    if (!peer.has_value()) {
        return std::unexpected(peer.error());
    }
    auto peer_key = import_public_key(*peer);
    if (!peer_key.has_value()) {
        return std::unexpected(peer_key.error());
    }

    EVP_PKEY* ephemeral_raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC",
                                                 std::string(kCurve).c_str());
    if (ephemeral_raw == nullptr) {
        return std::unexpected("ephemeral keygen failed");
    }
    PkeyPtr ephemeral(ephemeral_raw, &EVP_PKEY_free);

    auto content_key = derive_key(ephemeral.get(), peer_key->get());
    if (!content_key.has_value()) {
        return std::unexpected(content_key.error());
    }

    std::array<unsigned char, 65> point{};
    std::size_t point_length = 0;
    if (EVP_PKEY_get_octet_string_param(ephemeral.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                        point.data(), point.size(),
                                        &point_length) != 1 ||
        point_length != point.size()) {
        return std::unexpected("failed to export ephemeral key");
    }

    const std::span<const std::byte> x(
        reinterpret_cast<const std::byte*>(point.data() + 1), 32);
    const std::span<const std::byte> y(
        reinterpret_cast<const std::byte*>(point.data() + 33), 32);
    const std::string header =
        nlohmann::json{{"alg", "ECDH-ES"},
                       {"enc", "A256GCM"},
                       {"epk", nlohmann::json::parse(make_public_jwk_json(x, y))}}
            .dump();
    const std::string header_b64 = codec::base64url_encode_nopad(crypto::as_bytes(header));

    const auto iv = crypto::random_bytes(kIvLength);
    crypto::Bytes tag;
    auto ciphertext = aes_gcm_encrypt(*content_key, iv, crypto::as_bytes(header_b64),
                                      plaintext, tag);
    if (!ciphertext.has_value()) {
        return std::unexpected(ciphertext.error());
    }

    return header_b64 + ".." + codec::base64url_encode_nopad(iv) + "." +
           codec::base64url_encode_nopad(*ciphertext) + "." + codec::base64url_encode_nopad(tag);
}

std::expected<std::string, std::string> decrypt(std::string_view compact_jwe,
                                               std::string_view private_jwk_json) {
    std::array<std::string_view, 5> parts;
    std::size_t position = 0;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        const auto dot = compact_jwe.find('.', position);
        if (i == parts.size() - 1) {
            parts[i] = compact_jwe.substr(position);
        } else {
            if (dot == std::string_view::npos) {
                return std::unexpected("malformed JWE");
            }
            parts[i] = compact_jwe.substr(position, dot - position);
            position = dot + 1;
        }
    }
    if (!parts[1].empty()) {
        return std::unexpected("unexpected JWE CEK");
    }

    const auto header_bytes = codec::base64_decode(parts[0]);
    const auto iv = codec::base64_decode(parts[2]);
    const auto ciphertext = codec::base64_decode(parts[3]);
    const auto tag = codec::base64_decode(parts[4]);
    if (!header_bytes.has_value() || !iv.has_value() || !ciphertext.has_value() ||
        !tag.has_value()) {
        return std::unexpected("malformed JWE encoding");
    }

    const auto header = nlohmann::json::parse(
        crypto::as_string_view(*header_bytes), nullptr, false);
    if (header.is_discarded() || header.value("alg", "") != "ECDH-ES" ||
        header.value("enc", "") != "A256GCM" || !header.contains("epk")) {
        return std::unexpected("unsupported JWE header");
    }

    auto ephemeral = parse_public_jwk(header["epk"].dump());
    if (!ephemeral.has_value()) {
        return std::unexpected(ephemeral.error());
    }
    auto ephemeral_key = import_public_key(*ephemeral);
    if (!ephemeral_key.has_value()) {
        return std::unexpected(ephemeral_key.error());
    }

    const auto private_jwk = nlohmann::json::parse(private_jwk_json, nullptr, false);
    if (private_jwk.is_discarded() || !private_jwk.contains("d") ||
        !private_jwk["d"].is_string()) {
        return std::unexpected("invalid private JWK");
    }
    const auto private_bytes =
        codec::base64_decode(private_jwk["d"].get<std::string>());
    const auto x_bytes = codec::base64_decode(private_jwk.value("x", ""));
    const auto y_bytes = codec::base64_decode(private_jwk.value("y", ""));
    if (!private_bytes.has_value() || !x_bytes.has_value() || !y_bytes.has_value() ||
        x_bytes->size() != 32 || y_bytes->size() != 32) {
        return std::unexpected("invalid private JWK coordinates");
    }

    BnPtr private_bn(BN_bin2bn(
                         reinterpret_cast<const unsigned char*>(private_bytes->data()),
                         static_cast<int>(private_bytes->size()), nullptr),
                     &BN_free);
    if (!private_bn) {
        return std::unexpected("BN_bin2bn failed");
    }

    std::array<unsigned char, 65> point{};
    point[0] = 0x04;
    std::memcpy(point.data() + 1, x_bytes->data(), 32);
    std::memcpy(point.data() + 33, y_bytes->data(), 32);

    BldPtr builder(OSSL_PARAM_BLD_new(), &OSSL_PARAM_BLD_free);
    if (!builder ||
        OSSL_PARAM_BLD_push_utf8_string(builder.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                        const_cast<char*>(kGroup.data()), 0) != 1 ||
        OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_PRIV_KEY,
                               private_bn.get()) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(builder.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                         point.data(), point.size()) != 1) {
        return std::unexpected("failed to build private key parameters");
    }
    ParamPtr params(OSSL_PARAM_BLD_to_param(builder.get()), &OSSL_PARAM_free);
    if (!params) {
        return std::unexpected("OSSL_PARAM_BLD_to_param failed");
    }
    PkeyCtxPtr context(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr),
                       &EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_fromdata_init(context.get()) != 1) {
        return std::unexpected("EVP_PKEY_fromdata_init failed");
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_fromdata(context.get(), &raw, EVP_PKEY_KEYPAIR, params.get()) != 1) {
        return std::unexpected("EVP_PKEY_fromdata failed");
    }
    PkeyPtr private_key(raw, &EVP_PKEY_free);

    auto content_key = derive_key(private_key.get(), ephemeral_key->get());
    if (!content_key.has_value()) {
        return std::unexpected(content_key.error());
    }

    return aes_gcm_decrypt(*content_key, *iv, crypto::as_bytes(parts[0]), *ciphertext,
                           *tag);
}

}  // namespace ffsync::jwe

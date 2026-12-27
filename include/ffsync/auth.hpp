// SPDX-License-Identifier: MPL-2.0
//
// User authentication.
//
// Credentials arrive as HTTP Basic authentication (the front-end web server
// forwards the Authorization header over the private FastCGI socket). They are
// verified with PAM against the host's Linux accounts, and the numeric uid from
// the system user database identifies the user's stored data.
//
// No password material is retained after the request: BasicCredentials wipes
// its buffer on destruction.

#pragma once

#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include "ffsync/errors.hpp"

namespace ffsync {

struct UserIdentity {
    std::string username;
    std::uint64_t uid = 0;
};

class BasicCredentials {
  public:
    BasicCredentials() = default;
    BasicCredentials(std::string username, std::string password);
    BasicCredentials(BasicCredentials&& other) noexcept;
    BasicCredentials& operator=(BasicCredentials&& other) noexcept;
    BasicCredentials(const BasicCredentials&) = delete;
    BasicCredentials& operator=(const BasicCredentials&) = delete;
    ~BasicCredentials();

    [[nodiscard]] const std::string& username() const { return username_; }
    [[nodiscard]] const std::string& password() const { return password_; }

  private:
    void wipe() noexcept;

    std::string username_;
    std::string password_;
};

// Parse an `Authorization` header value. Returns std::nullopt when the scheme
// is not Basic or the payload is not a well-formed `user:password` pair.
[[nodiscard]] std::optional<BasicCredentials> parse_basic_authorization(
    std::string_view header);

class Authenticator {
  public:
    virtual ~Authenticator() = default;
    virtual std::expected<UserIdentity, ApiError> authenticate(
        std::string_view username, std::string_view password) = 0;
};

// Verifies the password through PAM and resolves the Linux uid with
// getpwnam_r().
class PamAuthenticator final : public Authenticator {
  public:
    explicit PamAuthenticator(std::string service);

    std::expected<UserIdentity, ApiError> authenticate(
        std::string_view username, std::string_view password) override;

  private:
    std::string service_;
};

// Fixed-credential authenticator for unit tests and local development.
class StaticAuthenticator final : public Authenticator {
  public:
    struct Entry {
        std::string password;
        std::uint64_t uid = 0;
    };

    explicit StaticAuthenticator(std::map<std::string, Entry, std::less<>> users);

    std::expected<UserIdentity, ApiError> authenticate(
        std::string_view username, std::string_view password) override;

  private:
    std::map<std::string, Entry, std::less<>> users_;
};

}  // namespace ffsync

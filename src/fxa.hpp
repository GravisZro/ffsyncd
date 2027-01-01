// SPDX-License-Identifier: MPL-2.0
//
// Minimal Firefox Accounts-compatible provider backed by PAM.
//
// Implements the parts of the FxA surface Firefox Desktop needs to sign in with
// Linux credentials and obtain Sync credentials:
//   - /.well-known/fxa-client-configuration
//   - content page + WebChannel login (fxaccounts:login / oauth_login)
//   - /v1/oauth/token (PKCE code exchange, scoped-keys JWE)
//   - /v1/profile, /v1/session/*, /v1/account/status, /v1/account/device*
//   - /1.0/sync/1.5 token server

#pragma once

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "auth.hpp"
#include "errors.hpp"
#include "hawk.hpp"
#include "http.hpp"
#include "settings.hpp"

namespace ffsync {

class LoginThrottle;

class FxaService {
public:
  FxaService(Settings settings, std::shared_ptr<Authenticator> authenticator,
             std::shared_ptr<LoginThrottle> login_throttle = nullptr);
  ~FxaService();

  FxaService(const FxaService &) = delete;
  FxaService &operator=(const FxaService &) = delete;

  [[nodiscard]] std::expected<void, DbError> initialize();

  // Returns a response when the path belongs to the FxA provider.
  [[nodiscard]] std::optional<http::Response> handle(const http::Request &request,
                                                     const std::vector<std::string> &segments);

private:
  struct Account {
    std::string uid;
    std::string username;
    std::string email;
    std::uint64_t linux_uid = 0;
    std::string scoped_key;
    std::string scoped_kid;
    std::string key_a;
    std::string key_b;
    std::int64_t created_at = 0;
  };

  struct Session {
    std::string id;
    std::string key;
    std::string uid;
    std::string token_hash;
    std::string session_id;
  };

  struct CreatedSession {
    std::string token;
    std::string id;
  };

  [[nodiscard]] std::optional<http::Response> handle_config(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_openid_config(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_page(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_settings(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_login(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_cli_login(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_token(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_profile(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_session_status(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_session_destroy(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_account_status(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_devices(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_device(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_oauth_destroy(const http::Request &);
  [[nodiscard]] std::optional<http::Response> handle_token_server(const http::Request &);

  [[nodiscard]] std::expected<Account, DbError> account_for(std::string_view username, std::uint64_t linux_uid,
                                                            std::string_view email_domain);
  [[nodiscard]] std::expected<std::optional<Account>, DbError> account_by_uid(std::string_view uid);
  [[nodiscard]] std::expected<std::optional<Account>, DbError> account_by_access_token(std::string_view token);

  [[nodiscard]] std::expected<CreatedSession, DbError> create_session(std::string_view uid);
  [[nodiscard]] std::expected<std::optional<Session>, DbError> session_by_id(std::string_view id);
  [[nodiscard]] std::expected<std::optional<Session>, DbError> authenticate_session(const http::Request &request);

  [[nodiscard]] std::expected<std::string, DbError> create_code(std::string_view uid, std::string_view client_id,
                                                                std::string_view scope, std::string_view challenge,
                                                                std::string_view keys_jwk,
                                                                std::string_view session_id);
  [[nodiscard]] std::expected<std::string, DbError> issue_access_token(std::string_view uid, std::string_view client_id,
                                                                       std::string_view scope,
                                                                       std::string_view session_id);
  [[nodiscard]] std::expected<std::string, DbError>
  issue_refresh_token(std::string_view uid, std::string_view client_id, std::string_view scope,
                      std::string_view session_id);

  [[nodiscard]] std::string scoped_keys_json(const Account &account) const;

  Settings m_settings;
  std::shared_ptr<Authenticator> m_authenticator;
  std::shared_ptr<LoginThrottle> m_login_throttle;
  std::string m_path;
  hawk::NonceCache m_nonce_cache;
};

} // namespace ffsync

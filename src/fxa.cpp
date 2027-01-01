// SPDX-License-Identifier: MPL-2.0

#include "fxa.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "codec.hpp"
#include "crypto.hpp"
#include "hawk.hpp"
#include "jwe.hpp"
#include "login_throttle.hpp"

namespace ffsync {

static constexpr std::int64_t kCodeLifetime = 600;
static constexpr std::int64_t kSessionLifetime = 30 * 24 * 60 * 60;
static constexpr std::int64_t kHawkLeewaySeconds = 60;
static constexpr std::int64_t kAccessTokenLifetime = 6 * 60 * 60;
static constexpr std::int64_t kRefreshTokenLifetime = 30 * 24 * 60 * 60;
static constexpr std::string_view kOldSyncScope = "https://identity.mozilla.com/apps/oldsync";

static std::int64_t now_seconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

static std::string random_hex(std::size_t bytes) { return codec::hex_encode(crypto::random_bytes(bytes)); }

static std::string random_token() { return codec::base64url_encode_nopad(crypto::random_bytes(32)); }

// Overwrite a string that held a secret before it is released.
static void wipe_string(std::string &text) {
  if (!text.empty()) {
    ::explicit_bzero(text.data(), text.size());
  }
  text.clear();
}

// RAII guard wiping a local secret string on every exit path.
struct WipeOnExit {
  std::string &text;
  ~WipeOnExit() { wipe_string(text); }
};

static std::string token_hash(std::string_view token) { return crypto::sha256_hex(token); }

// Canonical key identifier: `<created_at>-<base64url(sha256(key_b)[:16])>`.
// Used for the scoped-key kid, the CLI login key_id and the token-server
// fxa_kid so clients can correlate them.
static std::string key_id_from_key_b(std::int64_t created_at, std::string_view key_b) {
  const auto bytes = codec::base64_decode(key_b);
  if (!bytes.has_value()) {
    return {};
  }
  const auto digest = crypto::sha256(*bytes);
  return std::to_string(created_at) + "-" +
         codec::base64url_encode_nopad(std::span<const std::byte>(digest.data(), 16));
}

// True when a space-separated OAuth scope list grants the Sync scope.
static bool scope_has_oldsync(std::string_view scope) {
  std::size_t position = 0;
  while (position < scope.size()) {
    while (position < scope.size() && (scope[position] == ' ' || scope[position] == '\t')) {
      ++position;
    }
    const auto start = position;
    while (position < scope.size() && scope[position] != ' ' && scope[position] != '\t') {
      ++position;
    }
    if (position > start && scope.substr(start, position - start) == kOldSyncScope) {
      return true;
    }
  }
  return false;
}

static std::string key_word(std::string_view context) { return "identity.mozilla.com/picl/v1/" + std::string(context); }

class FxaSqliteError : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

struct FxaConnection {
  sqlite3 *db = nullptr;
  FxaConnection() = default;
  explicit FxaConnection(sqlite3 *handle) : db(handle) {}
  FxaConnection(const FxaConnection &) = delete;
  FxaConnection &operator=(const FxaConnection &) = delete;
  ~FxaConnection() {
    if (db != nullptr) {
      sqlite3_close(db);
    }
  }
};

static FxaConnection open_connection(const std::string &path, bool create) {
  sqlite3 *handle = nullptr;
  const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | (create ? SQLITE_OPEN_CREATE : 0);
  const int result = sqlite3_open_v2(path.c_str(), &handle, flags, nullptr);
  if (result != SQLITE_OK) {
    std::string message = handle != nullptr ? sqlite3_errmsg(handle) : "unable to open database";
    if (handle != nullptr) {
      sqlite3_close(handle);
    }
    throw FxaSqliteError(message);
  }
  sqlite3_busy_timeout(handle, 5000);
  return FxaConnection(handle);
}

static void exec(sqlite3 *db, std::string_view sql) {
  char *error = nullptr;
  if (sqlite3_exec(db, std::string(sql).c_str(), nullptr, nullptr, &error) != SQLITE_OK) {
    std::string message = error != nullptr ? error : sqlite3_errmsg(db);
    sqlite3_free(error);
    throw FxaSqliteError(message);
  }
}

class FxaTransaction {
public:
  explicit FxaTransaction(sqlite3 *db) : m_db(db) { exec(m_db, "BEGIN IMMEDIATE"); }
  FxaTransaction(const FxaTransaction &) = delete;
  FxaTransaction &operator=(const FxaTransaction &) = delete;
  ~FxaTransaction() {
    if (m_active) {
      try {
        exec(m_db, "ROLLBACK");
      } catch (...) {
      }
    }
  }
  void commit() {
    exec(m_db, "COMMIT");
    m_active = false;
  }

private:
  sqlite3 *m_db = nullptr;
  bool m_active = true;
};

class FxaStatement {
public:
  FxaStatement(sqlite3 *db, std::string_view sql) : m_db(db) {
    if (sqlite3_prepare_v2(db, sql.data(), static_cast<int>(sql.size()), &m_statement, nullptr) != SQLITE_OK) {
      throw FxaSqliteError(sqlite3_errmsg(db));
    }
  }
  FxaStatement(const FxaStatement &) = delete;
  FxaStatement &operator=(const FxaStatement &) = delete;
  ~FxaStatement() {
    if (m_statement != nullptr) {
      sqlite3_finalize(m_statement);
    }
  }

  FxaStatement &bind_int(int index, std::int64_t value) {
    if (sqlite3_bind_int64(m_statement, index, value) != SQLITE_OK) {
      throw FxaSqliteError(sqlite3_errmsg(m_db));
    }
    return *this;
  }
  FxaStatement &bind_opt_int(int index, std::optional<std::int64_t> value) {
    if (value.has_value()) {
      return bind_int(index, *value);
    }
    if (sqlite3_bind_null(m_statement, index) != SQLITE_OK) {
      throw FxaSqliteError(sqlite3_errmsg(m_db));
    }
    return *this;
  }
  FxaStatement &bind_text(int index, std::string_view value) {
    if (sqlite3_bind_text(m_statement, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) !=
        SQLITE_OK) {
      throw FxaSqliteError(sqlite3_errmsg(m_db));
    }
    return *this;
  }
  bool next() {
    const int result = sqlite3_step(m_statement);
    if (result == SQLITE_ROW) {
      return true;
    }
    if (result == SQLITE_DONE) {
      return false;
    }
    throw FxaSqliteError(sqlite3_errmsg(m_db));
  }
  void execute() {
    while (next()) {
    }
  }
  [[nodiscard]] std::int64_t column_int64(int column) const { return sqlite3_column_int64(m_statement, column); }
  [[nodiscard]] std::string column_text(int column) const {
    const auto *text = sqlite3_column_text(m_statement, column);
    if (text == nullptr) {
      return {};
    }
    return std::string(reinterpret_cast<const char *>(text),
                       static_cast<std::size_t>(sqlite3_column_bytes(m_statement, column)));
  }

private:
  sqlite3 *m_db = nullptr;
  sqlite3_stmt *m_statement = nullptr;
};

template <typename Function> static auto guard(Function &&function) -> std::invoke_result_t<Function> {
  using Result = std::invoke_result_t<Function>;
  try {
    return std::invoke(std::forward<Function>(function));
  } catch (const std::exception &error) {
    return Result(std::unexpected(DbError::internal(error.what())));
  }
}

// Drop rows that can no longer be used so the FxA database does not grow forever.
static void purge_expired_rows(sqlite3 *db, std::int64_t now) {
  FxaStatement codes(db, "DELETE FROM oauth_codes WHERE created_at < ?");
  codes.bind_int(1, now - kCodeLifetime);
  codes.execute();

  FxaStatement tokens(db, "DELETE FROM oauth_tokens WHERE expires_at <= ?");
  tokens.bind_int(1, now);
  tokens.execute();

  FxaStatement sessions(db, "DELETE FROM sessions WHERE created_at < ?");
  sessions.bind_int(1, now - kSessionLifetime);
  sessions.execute();
}

static std::optional<std::map<std::string, std::string, std::less<>>> parse_form(std::string_view body) {
  std::map<std::string, std::string, std::less<>> fields;
  std::size_t position = 0;
  while (position <= body.size()) {
    const auto ampersand = body.find('&', position);
    const std::string_view pair =
        ampersand == std::string_view::npos ? body.substr(position) : body.substr(position, ampersand - position);
    const auto equals = pair.find('=');
    if (equals != std::string_view::npos) {
      const auto name = http::url_decode(pair.substr(0, equals), true);
      const auto value = http::url_decode(pair.substr(equals + 1), true);
      if (!name.has_value() || !value.has_value()) {
        return std::nullopt;
      }
      fields.insert_or_assign(*name, *value);
    }
    if (ampersand == std::string_view::npos) {
      break;
    }
    position = ampersand + 1;
  }
  return fields;
}

// A redirect_uri is only accepted if it is an absolute http(s) URL without
// whitespace or control characters.
static bool is_valid_redirect_uri(std::string_view uri) {
  const auto scheme_end = uri.find("://");
  if (scheme_end == std::string_view::npos) {
    return false;
  }
  const auto scheme = uri.substr(0, scheme_end);
  if (scheme != "http" && scheme != "https") {
    return false;
  }
  if (uri.size() <= scheme_end + 3) {
    return false;
  }
  return std::all_of(uri.begin(), uri.end(), [](unsigned char c) { return c > 0x20 && c != 0x7F; });
}

static std::string_view field(const std::map<std::string, std::string, std::less<>> &fields, std::string_view name) {
  const auto iterator = fields.find(name);
  return iterator == fields.end() ? std::string_view{} : iterator->second;
}

// Read a string member without throwing when the JSON value has another type.
static std::string string_field(const nlohmann::json &body, std::string_view name, std::string fallback = {}) {
  const auto iterator = body.find(name);
  if (iterator == body.end() || !iterator->is_string()) {
    return fallback;
  }
  return iterator->get<std::string>();
}

static http::Response fxa_error(int status, int errno_value, std::string message) {
  return http::Response::json(
      status, nlohmann::json{
                  {"code", status}, {"errno", errno_value}, {"error", "Bad Request"}, {"message", std::move(message)}});
}

static http::Response unauthorized() { return fxa_error(401, 110, "Unauthorized"); }

static bool is_valid_pkce_challenge(std::string_view challenge) {
  // BASE64URL(SHA256(verifier)) without padding is always 43 characters.
  if (challenge.size() != 43) {
    return false;
  }
  return std::all_of(challenge.begin(), challenge.end(), [](unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
  });
}

static std::string email_domain_for(const http::Request &request) {
  return http::is_valid_server_name(request.server_name) ? request.server_name : "localhost";
}

static http::Response login_rate_limited(std::chrono::seconds retry_after) {
  auto response = http::Response::json(429, nlohmann::json{{"code", 429},
                                                           {"errno", 114},
                                                           {"error", "Too Many Requests"},
                                                           {"message", "Too many failed login attempts"}});
  response.set_header("Retry-After", std::to_string(retry_after.count()));
  return response;
}

static std::string_view client_ip(const http::Request &request) {
  return request.remote_addr.empty() ? std::string_view("unknown") : std::string_view(request.remote_addr);
}

static bool is_valid_email_local(std::string_view username) {
  return !username.empty() && std::all_of(username.begin(), username.end(), [](unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
           c == '-';
  });
}

static bool is_valid_device_id(std::string_view id) {
  if (id.empty() || id.size() > 64) {
    return false;
  }
  return std::all_of(id.begin(), id.end(), [](unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
           c == '-';
  });
}

static const char *kSchema = R"SQL(
CREATE TABLE IF NOT EXISTS accounts (
    uid        TEXT PRIMARY KEY,
    username   TEXT UNIQUE NOT NULL,
    email      TEXT UNIQUE NOT NULL,
    linux_uid  INTEGER NOT NULL,
    scoped_key TEXT NOT NULL,
    scoped_kid TEXT NOT NULL,
    key_a      TEXT NOT NULL,
    key_b      TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,
    key        TEXT NOT NULL,
    uid        TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
    code           TEXT PRIMARY KEY,
    uid            TEXT NOT NULL,
    client_id      TEXT NOT NULL,
    scope          TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    keys_jwk       TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    used           INTEGER NOT NULL DEFAULT 0,
    session_id     TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    uid        TEXT NOT NULL,
    client_id  TEXT NOT NULL,
    scope      TEXT NOT NULL,
    kind       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    rotated_at INTEGER NOT NULL DEFAULT 0,
    family_id  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS devices (
    id         TEXT PRIMARY KEY,
    uid        TEXT NOT NULL,
    name       TEXT NOT NULL,
    type       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    session_id TEXT NOT NULL DEFAULT ''
);
)SQL";

const char *kPage = R"HTML(<!doctype html>
<html><head><meta charset="utf-8"><title>Sign in to Sync</title>
<style>
body{font:16px system-ui,sans-serif;max-width:26rem;margin:4rem auto;padding:0 1rem}
label{display:block;margin:.8rem 0 .2rem}input{width:100%;padding:.5rem;font:inherit}
button{margin-top:1rem;padding:.6rem 1rem;font:inherit}#msg{margin-top:1rem;color:#b00}
</style></head><body>
<h1>Sign in to Sync</h1>
<p>Use your Linux account.</p>
<form id="form">
  <label for="username">Username</label><input id="username" name="username" autocomplete="username" required>
  <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>
<p id="msg"></p>
<script>
const pending = new Map();
let nextId = 0;
function webChannel(command, data) {
  return new Promise((resolve) => {
    const messageId = String(++nextId);
    pending.set(messageId, resolve);
    const detail = JSON.stringify({id: "account_updates", message: {command, messageId, data}});
    window.dispatchEvent(new CustomEvent("WebChannelMessageToChrome", {detail}));
    setTimeout(() => { if (pending.delete(messageId)) resolve(null); }, 3000);
  });
}
window.addEventListener("WebChannelMessageToContent", (event) => {
  try {
    const envelope = JSON.parse(event.detail);
    const message = envelope.message;
    const resolve = pending.get(message.messageId);
    if (resolve) { pending.delete(message.messageId); resolve(message.data); }
  } catch (_) {}
});
const params = new URLSearchParams(location.search);
const msg = document.getElementById("msg");
document.getElementById("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  msg.textContent = "";
  const body = new URLSearchParams(new FormData(event.target));
  params.forEach((value, key) => body.set(key, value));
  const canLink = await webChannel("fxaccounts:can_link_account", {email: body.get("email") || body.get("username")});
  if (canLink && canLink.ok === false) { msg.textContent = "Sign-in cancelled."; return; }
  const response = await fetch("/fxa/login", {method: "POST", body});
  const result = await response.json().catch(() => ({}));
  if (!response.ok) { msg.textContent = result.message || "Sign-in failed."; return; }
  sessionStorage.setItem("ffsync_login", JSON.stringify({
    uid: result.uid,
    email: result.email,
    sessionToken: result.session_token,
    code: result.code,
    state: result.state
  }));
  const next = new URLSearchParams({
    context: params.get("context") || "oauth_webchannel_v1",
    entrypoint: params.get("entrypoint") || "fxa_app_menu",
    uid: result.uid,
    email: result.email
  });
  location.href = "/settings?" + next.toString();
});
</script></body></html>)HTML";

const char *kSettingsPage = R"HTML(<!doctype html>
<html><head><meta charset="utf-8"><title>Choose what to sync</title>
<style>
body{font:16px system-ui,sans-serif;max-width:26rem;margin:4rem auto;padding:0 1rem}
button{margin-top:1rem;padding:.6rem 1rem;font:inherit}#msg{margin-top:1rem;color:#b00}
label.engine{display:block;margin:.35rem 0;font-weight:normal}
label.engine input{margin-right:.5rem}
</style></head><body>
<h1>Choose what to sync</h1>
<p id="account"></p>
<div id="engines">
  <label class="engine"><input type="checkbox" value="bookmarks" checked>Bookmarks</label>
  <label class="engine"><input type="checkbox" value="history" checked>History</label>
  <label class="engine"><input type="checkbox" value="tabs" checked>Tabs</label>
  <label class="engine"><input type="checkbox" value="passwords" checked>Passwords</label>
  <label class="engine"><input type="checkbox" value="addons" checked>Add-ons</label>
  <label class="engine"><input type="checkbox" value="prefs" checked>Preferences</label>
  <label class="engine"><input type="checkbox" value="addresses" checked>Addresses</label>
  <label class="engine"><input type="checkbox" value="creditcards" checked>Payment methods</label>
</div>
<button id="start" type="button">Start Sync</button>
<p id="msg"></p>
<script>
const pending = new Map();
let nextId = 0;
function webChannel(command, data) {
  return new Promise((resolve) => {
    const messageId = String(++nextId);
    pending.set(messageId, resolve);
    const detail = JSON.stringify({id: "account_updates", message: {command, messageId, data}});
    window.dispatchEvent(new CustomEvent("WebChannelMessageToChrome", {detail}));
    setTimeout(() => { if (pending.delete(messageId)) resolve(null); }, 3000);
  });
}
window.addEventListener("WebChannelMessageToContent", (event) => {
  try {
    const envelope = JSON.parse(event.detail);
    const message = envelope.message;
    const resolve = pending.get(message.messageId);
    if (resolve) { pending.delete(message.messageId); resolve(message.data); }
  } catch (_) {}
});
const params = new URLSearchParams(location.search);
const msg = document.getElementById("msg");
let login = null;
try { login = JSON.parse(sessionStorage.getItem("ffsync_login") || "null"); } catch (_) {}
if (!login || !login.sessionToken || !login.code || !login.state) {
  msg.textContent = "Open this page from Firefox's Sync sign-in flow.";
} else {
  document.getElementById("account").textContent = "Signed in as " + (params.get("email") || login.email);
  document.getElementById("start").addEventListener("click", async () => {
    const boxes = Array.from(document.querySelectorAll("#engines input[type=checkbox]"));
    const offeredEngines = boxes.map((box) => box.value);
    const declinedEngines = boxes.filter((box) => !box.checked).map((box) => box.value);
    msg.textContent = "Enabling Sync...";
    const loginResponse = await webChannel("fxaccounts:login", {
      uid: login.uid,
      email: login.email,
      sessionToken: login.sessionToken,
      verified: true,
      authAt: Math.floor(Date.now() / 1000),
      customizeSync: true,
      services: {sync: {offeredEngines, declinedEngines}}
    });
    if (loginResponse && loginResponse.ok === false) { msg.textContent = "Could not sign in."; return; }
    const oauthResponse = await webChannel("fxaccounts:oauth_login", {
      code: login.code,
      state: login.state,
      action: "signin",
      offeredSyncEngines: offeredEngines,
      declinedSyncEngines: declinedEngines
    });
    if (oauthResponse && oauthResponse.ok === false) { msg.textContent = "Could not enable Sync."; return; }
    sessionStorage.removeItem("ffsync_login");
    document.body.innerHTML = "<h1>Sync enabled</h1><p>You can close this tab and return to Firefox.</p>";
  });
}
</script></body></html>)HTML";

FxaService::FxaService(Settings settings, std::shared_ptr<Authenticator> authenticator,
                       std::shared_ptr<LoginThrottle> login_throttle)
    : m_settings(std::move(settings)), m_authenticator(std::move(authenticator)),
      m_login_throttle(std::move(login_throttle)), m_path(m_settings.fxa_database_url) {}

FxaService::~FxaService() = default;

static void ensure_column(sqlite3 *db, std::string_view table, std::string_view column,
                          std::string_view declaration) {
  FxaStatement info(db, "PRAGMA table_info(" + std::string(table) + ")");
  while (info.next()) {
    if (info.column_text(1) == column) {
      return;
    }
  }
  exec(db, "ALTER TABLE " + std::string(table) + " ADD COLUMN " + std::string(column) + " " +
               std::string(declaration));
}

std::expected<void, DbError> FxaService::initialize() {
  return guard([&]() -> std::expected<void, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    exec(connection.db, "PRAGMA journal_mode = WAL");
    exec(connection.db, kSchema);
    // Existing databases predate the session linkage and rotation columns.
    ensure_column(connection.db, "oauth_codes", "session_id", "TEXT NOT NULL DEFAULT ''");
    ensure_column(connection.db, "oauth_tokens", "session_id", "TEXT NOT NULL DEFAULT ''");
    ensure_column(connection.db, "devices", "session_id", "TEXT NOT NULL DEFAULT ''");
    ensure_column(connection.db, "oauth_tokens", "rotated_at", "INTEGER NOT NULL DEFAULT 0");
    ensure_column(connection.db, "oauth_tokens", "family_id", "TEXT NOT NULL DEFAULT ''");
    return {};
  });
}

std::expected<FxaService::Account, DbError> FxaService::account_for(std::string_view username, std::uint64_t linux_uid,
                                                                    std::string_view email_domain) {
  return guard([&]() -> std::expected<Account, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    const std::string uid = crypto::sha256_hex(username).substr(0, 32);
    const std::string email = std::string(username) + "@" + std::string(email_domain);

    const auto read_account = [&]() -> std::optional<Account> {
      FxaStatement select(connection.db, "SELECT uid, username, email, linux_uid, scoped_key, "
                                         "scoped_kid, key_a, key_b, created_at FROM accounts WHERE uid = ?");
      select.bind_text(1, uid);
      if (!select.next()) {
        return std::nullopt;
      }
      return Account{.uid = select.column_text(0),
                     .username = select.column_text(1),
                     .email = select.column_text(2),
                     .linux_uid = static_cast<std::uint64_t>(select.column_int64(3)),
                     .scoped_key = select.column_text(4),
                     .scoped_kid = select.column_text(5),
                     .key_a = select.column_text(6),
                     .key_b = select.column_text(7),
                     .created_at = select.column_int64(8)};
    };

    if (auto existing = read_account(); existing.has_value()) {
      return *existing;
    }

    const std::int64_t created_at = now_seconds();
    const std::string key_a = codec::base64url_encode_nopad(crypto::random_bytes(32));
    const std::string key_b = codec::base64url_encode_nopad(crypto::random_bytes(32));
    const std::string scoped_key = codec::base64url_encode_nopad(crypto::random_bytes(64));
    const std::string kid = key_id_from_key_b(created_at, key_b);
    if (kid.empty()) {
      return std::unexpected(DbError::internal("scoped key encoding failed"));
    }

    FxaStatement insert(connection.db, "INSERT INTO accounts(uid, username, email, linux_uid, scoped_key, "
                                       "scoped_kid, key_a, key_b, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) "
                                       "ON CONFLICT(uid) DO NOTHING");
    insert.bind_text(1, uid);
    insert.bind_text(2, username);
    insert.bind_text(3, email);
    insert.bind_int(4, static_cast<std::int64_t>(linux_uid));
    insert.bind_text(5, scoped_key);
    insert.bind_text(6, kid);
    insert.bind_text(7, key_a);
    insert.bind_text(8, key_b);
    insert.bind_int(9, created_at);
    insert.execute();

    if (sqlite3_changes(connection.db) == 0) {
      // A concurrent first login created the account; use the winning row so both
      // requests agree on the scoped keys.
      if (auto raced = read_account(); raced.has_value()) {
        return *raced;
      }
      return std::unexpected(DbError::internal("account creation race"));
    }

    return Account{.uid = uid,
                   .username = std::string(username),
                   .email = email,
                   .linux_uid = linux_uid,
                   .scoped_key = scoped_key,
                   .scoped_kid = kid,
                   .key_a = key_a,
                   .key_b = key_b,
                   .created_at = created_at};
  });
}

std::expected<std::optional<FxaService::Account>, DbError> FxaService::account_by_uid(std::string_view uid) {
  return guard([&]() -> std::expected<std::optional<Account>, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    FxaStatement select(connection.db, "SELECT uid, username, email, linux_uid, scoped_key, "
                                       "scoped_kid, key_a, key_b, created_at FROM accounts WHERE uid = ?");
    select.bind_text(1, uid);
    if (!select.next()) {
      return std::optional<Account>{};
    }
    return std::optional<Account>(Account{.uid = select.column_text(0),
                                          .username = select.column_text(1),
                                          .email = select.column_text(2),
                                          .linux_uid = static_cast<std::uint64_t>(select.column_int64(3)),
                                          .scoped_key = select.column_text(4),
                                          .scoped_kid = select.column_text(5),
                                          .key_a = select.column_text(6),
                                          .key_b = select.column_text(7),
                                          .created_at = select.column_int64(8)});
  });
}

std::expected<std::optional<FxaService::Account>, DbError> FxaService::account_by_access_token(std::string_view token) {
  return guard([&]() -> std::expected<std::optional<Account>, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    FxaStatement select(connection.db, "SELECT uid FROM oauth_tokens WHERE token_hash = ? "
                                       "AND kind = 'access' AND expires_at > ?");
    select.bind_text(1, token_hash(token));
    select.bind_int(2, now_seconds());
    if (!select.next()) {
      return std::optional<Account>{};
    }
    const std::string uid = select.column_text(0);
    return account_by_uid(uid);
  });
}

std::expected<FxaService::CreatedSession, DbError> FxaService::create_session(std::string_view uid) {
  return guard([&]() -> std::expected<CreatedSession, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    purge_expired_rows(connection.db, now_seconds());
    const std::string token = random_hex(32);
    const auto token_bytes = codec::hex_decode(token);
    if (!token_bytes.has_value()) {
      return std::unexpected(DbError::internal("session token encoding failed"));
    }
    const auto derived = crypto::hkdf_sha256(*token_bytes, {}, crypto::as_bytes(key_word("sessionToken")), 96);
    const std::string id = codec::hex_encode(std::span<const std::byte>(derived.data(), 32));
    const std::string key = codec::hex_encode(std::span<const std::byte>(derived.data() + 32, 32));

    FxaStatement insert(connection.db, "INSERT INTO sessions(id, key, uid, created_at) "
                                       "VALUES(?, ?, ?, ?)");
    insert.bind_text(1, id);
    insert.bind_text(2, key);
    insert.bind_text(3, uid);
    insert.bind_int(4, now_seconds());
    insert.execute();
    return CreatedSession{.token = token, .id = id};
  });
}

std::expected<std::optional<FxaService::Session>, DbError> FxaService::session_by_id(std::string_view id) {
  return guard([&]() -> std::expected<std::optional<Session>, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    FxaStatement select(connection.db, "SELECT id, key, uid, created_at FROM sessions WHERE id = ?");
    select.bind_text(1, id);
    if (!select.next()) {
      return std::optional<Session>{};
    }
    if (select.column_int64(3) < now_seconds() - kSessionLifetime) {
      return std::optional<Session>{};
    }
    const std::string session_id = select.column_text(0);
    return std::optional<Session>(Session{.id = session_id,
                                          .key = select.column_text(1),
                                          .uid = select.column_text(2),
                                          .token_hash = {},
                                          .session_id = session_id});
  });
}

std::expected<std::optional<FxaService::Session>, DbError>
FxaService::authenticate_session(const http::Request &request) {
  const auto header = request.header("authorization");
  if (!header.has_value()) {
    return std::optional<Session>{};
  }

  if (header->starts_with("Bearer ")) {
    const std::string_view bearer = std::string_view(*header).substr(7);
    if (bearer.starts_with("fxs_")) {
      return session_by_id(bearer.substr(4));
    }
    // fxa-client authenticates device registration and fxa-credentials
    // token requests with the OAuth refresh token as a bearer token.
    FxaConnection connection = open_connection(m_path, true);
    const std::string hash = token_hash(bearer);
    FxaStatement select(connection.db, "SELECT uid, session_id FROM oauth_tokens WHERE token_hash = ? "
                                       "AND kind = 'refresh' AND expires_at > ? AND rotated_at = 0");
    select.bind_text(1, hash);
    select.bind_int(2, now_seconds());
    if (!select.next()) {
      return std::optional<Session>{};
    }
    return std::optional<Session>(Session{.id = "",
                                          .key = "",
                                          .uid = select.column_text(0),
                                          .token_hash = hash,
                                          .session_id = select.column_text(1)});
  }

  if (header->starts_with("Hawk ")) {
    auto parsed = hawk::parse_header(*header);
    if (!parsed.has_value()) {
      return std::optional<Session>{};
    }
    auto session = session_by_id(parsed->id);
    if (!session.has_value() || !session->has_value()) {
      return std::optional<Session>{};
    }
    const auto key_bytes = codec::hex_decode((*session)->key);
    if (!key_bytes.has_value()) {
      return std::optional<Session>{};
    }
    const auto host_header = request.header("host");
    if (!host_header.has_value()) {
      return std::optional<Session>{};
    }
    const auto port = http::port_from_host(*host_header, request.scheme);
    if (!port.has_value()) {
      return std::optional<Session>{};
    }
    std::string resource = request.path;
    if (!request.query.empty()) {
      resource += "?" + request.query;
    }
    std::int64_t ts = 0;
    const auto result = std::from_chars(parsed->ts.data(), parsed->ts.data() + parsed->ts.size(), ts);
    if (result.ec != std::errc{} || result.ptr != parsed->ts.data() + parsed->ts.size()) {
      return std::optional<Session>{};
    }
    const std::int64_t now = now_seconds();
    if (ts > now + kHawkLeewaySeconds || ts < now - kHawkLeewaySeconds) {
      return std::optional<Session>{};
    }
    std::string normalized = "hawk.1.header\n";
    normalized += parsed->ts + "\n" + parsed->nonce + "\n" + std::string(request.method_text) + "\n" + resource + "\n" +
                  http::host_without_port(*host_header) + "\n" + std::to_string(*port) + "\n" + parsed->hash + "\n" +
                  parsed->ext + "\n";
    const auto mac = crypto::hmac_sha256(*key_bytes, crypto::as_bytes(normalized));
    const auto actual = codec::base64_decode(parsed->mac);
    if (!actual.has_value() || !crypto::constant_time_equal(mac, *actual)) {
      return std::optional<Session>{};
    }
    if (!hawk::verify_payload_hash(parsed->hash, request.header("content-type").value_or(""), request.body)) {
      return std::optional<Session>{};
    }
    if (!m_nonce_cache.check_and_record(parsed->id, parsed->ts, parsed->nonce, now, kHawkLeewaySeconds)) {
      return std::optional<Session>{};
    }
    return session;
  }

  return std::optional<Session>{};
}

std::expected<std::string, DbError> FxaService::create_code(std::string_view uid, std::string_view client_id,
                                                            std::string_view scope, std::string_view challenge,
                                                            std::string_view keys_jwk, std::string_view session_id) {
  return guard([&]() -> std::expected<std::string, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    const std::string code = random_hex(16);
    FxaStatement insert(connection.db, "INSERT INTO oauth_codes(code, uid, client_id, scope, code_challenge, "
                                       "keys_jwk, created_at, session_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?)");
    insert.bind_text(1, code);
    insert.bind_text(2, uid);
    insert.bind_text(3, client_id);
    insert.bind_text(4, scope);
    insert.bind_text(5, challenge);
    insert.bind_text(6, keys_jwk);
    insert.bind_int(7, now_seconds());
    insert.bind_text(8, session_id);
    insert.execute();
    return code;
  });
}

std::expected<std::string, DbError> FxaService::issue_access_token(std::string_view uid, std::string_view client_id,
                                                                   std::string_view scope,
                                                                   std::string_view session_id) {
  return guard([&]() -> std::expected<std::string, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    purge_expired_rows(connection.db, now_seconds());
    const std::string token = random_token();
    FxaStatement insert(connection.db, "INSERT INTO oauth_tokens(token_hash, uid, client_id, scope, kind, "
                                       "created_at, expires_at, session_id) VALUES(?, ?, ?, ?, 'access', ?, ?, ?)");
    insert.bind_text(1, token_hash(token));
    insert.bind_text(2, uid);
    insert.bind_text(3, client_id);
    insert.bind_text(4, scope);
    insert.bind_int(5, now_seconds());
    insert.bind_int(6, now_seconds() + kAccessTokenLifetime);
    insert.bind_text(7, session_id);
    insert.execute();
    return token;
  });
}

std::expected<std::string, DbError> FxaService::issue_refresh_token(std::string_view uid, std::string_view client_id,
                                                                    std::string_view scope,
                                                                    std::string_view session_id) {
  return guard([&]() -> std::expected<std::string, DbError> {
    FxaConnection connection = open_connection(m_path, true);
    const std::string token = random_token();
    FxaStatement insert(connection.db,
                        "INSERT INTO oauth_tokens(token_hash, uid, client_id, scope, kind, created_at, "
                        "expires_at, session_id, family_id) VALUES(?, ?, ?, ?, 'refresh', ?, ?, ?, ?)");
    insert.bind_text(1, token_hash(token));
    insert.bind_text(2, uid);
    insert.bind_text(3, client_id);
    insert.bind_text(4, scope);
    insert.bind_int(5, now_seconds());
    insert.bind_int(6, now_seconds() + kRefreshTokenLifetime);
    insert.bind_text(7, session_id);
    insert.bind_text(8, random_hex(16));
    insert.execute();
    return token;
  });
}

static std::string scoped_keys_json_for(std::string_view kid, std::string_view key) {
  return nlohmann::json{{std::string(kOldSyncScope), nlohmann::json{{"scope", std::string(kOldSyncScope)},
                                                                    {"kid", std::string(kid)},
                                                                    {"kty", "oct"},
                                                                    {"k", std::string(key)}}}}
      .dump();
}

std::string FxaService::scoped_keys_json(const Account &account) const {
  return scoped_keys_json_for(account.scoped_kid, account.scoped_key);
}

std::optional<http::Response> FxaService::handle(const http::Request &request,
                                                 const std::vector<std::string> &segments) {
  if (segments.size() == 2 && segments[0] == ".well-known" && segments[1] == "fxa-client-configuration") {
    return handle_config(request);
  }
  if (segments.empty()) {
    return handle_page(request);
  }
  if (segments.size() == 1 && segments[0] == "settings") {
    return handle_settings(request);
  }
  if (segments.size() == 2 && segments[0] == "fxa" && segments[1] == "login") {
    return handle_login(request);
  }
  if (segments.size() == 2 && segments[0] == "fxa" && segments[1] == "cli-login") {
    return handle_cli_login(request);
  }
  if (segments.size() == 2 && segments[0] == "v1" && segments[1] == "destroy") {
    return handle_oauth_destroy(request);
  }
  if (segments.size() == 2 && segments[0] == "v1" && segments[1] == "profile") {
    return handle_profile(request);
  }
  if (segments.size() == 3 && segments[0] == "v1") {
    if (segments[1] == "oauth" && segments[2] == "token") {
      return handle_token(request);
    }
    if (segments[1] == "oauth" && segments[2] == "destroy") {
      return handle_oauth_destroy(request);
    }
    if (segments[1] == "session" && segments[2] == "status") {
      return handle_session_status(request);
    }
    if (segments[1] == "session" && segments[2] == "destroy") {
      return handle_session_destroy(request);
    }
    if (segments[1] == "account" && segments[2] == "status") {
      return handle_account_status(request);
    }
    if (segments[1] == "account" && segments[2] == "devices") {
      return handle_devices(request);
    }
    if (segments[1] == "account" && segments[2] == "device") {
      return handle_device(request);
    }
  }
  if (segments.size() == 3 && segments[0] == "1.0" && segments[1] == "sync" && segments[2] == "1.5") {
    return handle_token_server(request);
  }
  return std::nullopt;
}

std::optional<http::Response> FxaService::handle_config(const http::Request &request) {
  const std::string base_url = request.base_url();
  const nlohmann::json config{
      {"auth_server_base_url", base_url},    {"oauth_server_base_url", base_url},
      {"profile_server_base_url", base_url}, {"sync_tokenserver_base_url", base_url},
      {"pairing_server_base_uri", base_url},
  };
  return http::Response::json(200, config);
}

std::optional<http::Response> FxaService::handle_page(const http::Request &request) {
  if (request.method != http::Method::Get) {
    return http::Response::text(405, "Method Not Allowed");
  }
  return http::Response::text(200, kPage, "text/html; charset=utf-8");
}

std::optional<http::Response> FxaService::handle_settings(const http::Request &request) {
  if (request.method != http::Method::Get) {
    return http::Response::text(405, "Method Not Allowed");
  }
  return http::Response::text(200, kSettingsPage, "text/html; charset=utf-8");
}

std::optional<http::Response> FxaService::handle_login(const http::Request &request) {
  if (request.method != http::Method::Post) {
    return http::Response::text(405, "Method Not Allowed");
  }

  const auto login_time = std::chrono::steady_clock::now();
  const auto ip = client_ip(request);
  if (m_login_throttle != nullptr) {
    const auto decision = m_login_throttle->check(ip, login_time);
    if (!decision.allowed) {
      return login_rate_limited(decision.retry_after);
    }
  }

  auto fields = parse_form(request.body);
  if (!fields.has_value()) {
    return fxa_error(400, 108, "Invalid form body");
  }
  const std::string username(field(*fields, "username"));
  std::string password(field(*fields, "password"));
  WipeOnExit password_wipe{password};
  if (auto stored = fields->find("password"); stored != fields->end()) {
    wipe_string(stored->second);
    fields->erase(stored);
  }
  if (!is_valid_email_local(username) || password.empty()) {
    if (m_login_throttle != nullptr) {
      m_login_throttle->record_failure(ip, login_time);
    }
    return unauthorized();
  }
  if (m_authenticator == nullptr) {
    return fxa_error(500, 999, "No authenticator configured");
  }
  auto identity = m_authenticator->authenticate(username, password);
  if (!identity.has_value()) {
    if (m_login_throttle != nullptr) {
      m_login_throttle->record_failure(ip, login_time);
    }
    return unauthorized();
  }
  if (m_login_throttle != nullptr) {
    m_login_throttle->record_success(ip);
  }

  const std::string client_id(field(*fields, "client_id"));
  const std::string scope(field(*fields, "scope"));
  const std::string state(field(*fields, "state"));
  const std::string challenge(field(*fields, "code_challenge"));
  const std::string challenge_method(field(*fields, "code_challenge_method"));
  const std::string keys_jwk(field(*fields, "keys_jwk"));
  const std::string redirect_uri(field(*fields, "redirect_uri"));

  if (!is_valid_pkce_challenge(challenge) || challenge_method != "S256") {
    return fxa_error(400, 108, "Missing or invalid PKCE challenge");
  }
  if (!client_id.empty() && client_id != m_settings.fxa_client_id) {
    return fxa_error(400, 103, "Unknown client id");
  }
  if (!redirect_uri.empty() && !is_valid_redirect_uri(redirect_uri)) {
    return fxa_error(400, 108, "Invalid redirect_uri");
  }

  const std::string email_domain = email_domain_for(request);
  auto account = account_for(identity->username, identity->uid, email_domain);
  if (!account.has_value()) {
    return fxa_error(500, 999, "Account lookup failed");
  }

  auto session = create_session(account->uid);
  if (!session.has_value()) {
    return fxa_error(500, 999, "Session creation failed");
  }

  const std::string effective_client_id = client_id.empty() ? m_settings.fxa_client_id : client_id;
  auto code = create_code(account->uid, effective_client_id, scope, challenge, keys_jwk, session->id);
  if (!code.has_value()) {
    return fxa_error(500, 999, "Authorization code creation failed");
  }

  return http::Response::json(200, nlohmann::json{{"uid", account->uid},
                                                  {"email", account->email},
                                                  {"session_token", session->token},
                                                  {"code", *code},
                                                  {"state", state}});
}

std::optional<http::Response> FxaService::handle_cli_login(const http::Request &request) {
  if (request.method != http::Method::Post) {
    return http::Response::text(405, "Method Not Allowed");
  }

  const auto login_time = std::chrono::steady_clock::now();
  const auto ip = client_ip(request);
  if (m_login_throttle != nullptr) {
    const auto decision = m_login_throttle->check(ip, login_time);
    if (!decision.allowed) {
      return login_rate_limited(decision.retry_after);
    }
  }

  auto body = nlohmann::json::parse(request.body, nullptr, false);
  if (body.is_discarded() || !body.is_object()) {
    return fxa_error(400, 107, "Invalid JSON body");
  }
  const std::string username = string_field(body, "username");
  std::string password = string_field(body, "password");
  WipeOnExit password_wipe{password};
  if (auto stored = body.find("password"); stored != body.end() && stored->is_string()) {
    wipe_string(stored->get_ref<std::string &>());
  }
  if (!is_valid_email_local(username) || password.empty()) {
    if (m_login_throttle != nullptr) {
      m_login_throttle->record_failure(ip, login_time);
    }
    return unauthorized();
  }
  if (m_authenticator == nullptr) {
    return fxa_error(500, 999, "No authenticator configured");
  }
  auto identity = m_authenticator->authenticate(username, password);
  if (!identity.has_value()) {
    if (m_login_throttle != nullptr) {
      m_login_throttle->record_failure(ip, login_time);
    }
    return unauthorized();
  }
  if (m_login_throttle != nullptr) {
    m_login_throttle->record_success(ip);
  }

  const std::string email_domain = email_domain_for(request);
  auto account = account_for(identity->username, identity->uid, email_domain);
  if (!account.has_value()) {
    return fxa_error(500, 999, "Account lookup failed");
  }
  auto session = create_session(account->uid);
  if (!session.has_value()) {
    return fxa_error(500, 999, "Session creation failed");
  }
  const std::string client_id = string_field(body, "client_id", m_settings.fxa_client_id);
  auto access = issue_access_token(account->uid, client_id, kOldSyncScope, session->id);
  auto refresh = issue_refresh_token(account->uid, client_id, kOldSyncScope, session->id);
  if (!access.has_value() || !refresh.has_value()) {
    return fxa_error(500, 999, "Token creation failed");
  }

  const std::string key_id = key_id_from_key_b(account->created_at, account->key_b);

  return http::Response::json(200, nlohmann::json{{"uid", account->uid},
                                                  {"email", account->email},
                                                  {"session_token", session->token},
                                                  {"access_token", *access},
                                                  {"refresh_token", *refresh},
                                                  {"key_a", account->key_a},
                                                  {"key_b", account->key_b},
                                                  {"key_id", key_id},
                                                  {"expires_in", kAccessTokenLifetime}});
}

std::optional<http::Response> FxaService::handle_token(const http::Request &request) {
  if (request.method != http::Method::Post) {
    return http::Response::text(405, "Method Not Allowed");
  }
  const auto body = nlohmann::json::parse(request.body, nullptr, false);
  if (body.is_discarded() || !body.is_object()) {
    return fxa_error(400, 107, "Invalid JSON body");
  }
  const std::string grant = string_field(body, "grant_type");

  if (grant == "authorization_code") {
    const std::string code = string_field(body, "code");
    const std::string client_id = string_field(body, "client_id");
    const std::string verifier = string_field(body, "code_verifier");
    if (code.empty() || client_id.empty()) {
      return fxa_error(400, 108, "Missing parameters");
    }

    FxaConnection connection = open_connection(m_path, true);
    FxaTransaction transaction(connection.db);
    FxaStatement select(connection.db,
                        "SELECT uid, client_id, scope, code_challenge, keys_jwk, created_at, used, session_id "
                        "FROM oauth_codes WHERE code = ?");
    select.bind_text(1, code);
    if (!select.next()) {
      return fxa_error(400, 105, "Unknown code");
    }
    const std::string uid = select.column_text(0);
    const std::string stored_client = select.column_text(1);
    const std::string scope = select.column_text(2);
    const std::string challenge = select.column_text(3);
    const std::string keys_jwk = select.column_text(4);
    const std::int64_t created_at = select.column_int64(5);
    const bool used = select.column_int64(6) != 0;
    const std::string session_id = select.column_text(7);

    if (used || created_at < now_seconds() - kCodeLifetime) {
      return fxa_error(400, 107, "Expired code");
    }
    if (stored_client != client_id) {
      return fxa_error(400, 103, "Incorrect client id");
    }
    if (!is_valid_pkce_challenge(challenge) || verifier.empty() ||
        codec::base64url_encode_nopad(crypto::sha256(verifier)) != challenge) {
      return fxa_error(400, 109, "Invalid code verifier");
    }

    // Encrypt the scoped keys before the code is consumed: a bad keys_jwk must
    // fail the exchange without burning the code.
    std::optional<std::string> keys_jwe;
    if (!keys_jwk.empty()) {
      FxaStatement account_select(connection.db, "SELECT scoped_kid, scoped_key FROM accounts WHERE uid = ?");
      account_select.bind_text(1, uid);
      if (!account_select.next()) {
        return fxa_error(400, 108, "Unknown account");
      }
      auto jwk_json = codec::base64_decode(keys_jwk);
      if (!jwk_json.has_value()) {
        return fxa_error(400, 108, "Invalid keys_jwk");
      }
      auto encrypted = jwe::encrypt(crypto::as_string_view(*jwk_json),
                                    scoped_keys_json_for(account_select.column_text(0), account_select.column_text(1)));
      if (!encrypted.has_value()) {
        return fxa_error(400, 108, "Invalid keys_jwk");
      }
      keys_jwe = std::move(*encrypted);
    }

    FxaStatement mark(connection.db, "UPDATE oauth_codes SET used = 1 WHERE code = ? AND used = 0");
    mark.bind_text(1, code);
    mark.execute();
    if (sqlite3_changes(connection.db) != 1) {
      return fxa_error(400, 107, "Expired code");
    }

    // Issue the tokens in the same transaction as marking the code used, so a
    // failure never leaves the code consumed with no tokens.
    const std::int64_t now = now_seconds();
    const std::string family_id = random_hex(16);
    const std::string access_token = random_token();
    const std::string refresh_token = random_token();
    FxaStatement access_insert(connection.db,
                               "INSERT INTO oauth_tokens(token_hash, uid, client_id, scope, kind, created_at, "
                               "expires_at, session_id, family_id) VALUES(?, ?, ?, ?, 'access', ?, ?, ?, ?)");
    access_insert.bind_text(1, token_hash(access_token));
    access_insert.bind_text(2, uid);
    access_insert.bind_text(3, client_id);
    access_insert.bind_text(4, scope);
    access_insert.bind_int(5, now);
    access_insert.bind_int(6, now + kAccessTokenLifetime);
    access_insert.bind_text(7, session_id);
    access_insert.bind_text(8, family_id);
    access_insert.execute();

    FxaStatement refresh_insert(connection.db,
                                "INSERT INTO oauth_tokens(token_hash, uid, client_id, scope, kind, created_at, "
                                "expires_at, session_id, family_id) VALUES(?, ?, ?, ?, 'refresh', ?, ?, ?, ?)");
    refresh_insert.bind_text(1, token_hash(refresh_token));
    refresh_insert.bind_text(2, uid);
    refresh_insert.bind_text(3, client_id);
    refresh_insert.bind_text(4, scope);
    refresh_insert.bind_int(5, now);
    refresh_insert.bind_int(6, now + kRefreshTokenLifetime);
    refresh_insert.bind_text(7, session_id);
    refresh_insert.bind_text(8, family_id);
    refresh_insert.execute();
    transaction.commit();

    nlohmann::json response{{"access_token", access_token},
                            {"refresh_token", refresh_token},
                            {"scope", scope},
                            {"expires_in", kAccessTokenLifetime},
                            {"token_type", "bearer"}};
    if (keys_jwe.has_value()) {
      response["keys_jwe"] = *keys_jwe;
    }
    return http::Response::json(200, response);
  }

  if (grant == "refresh_token") {
    const std::string refresh = string_field(body, "refresh_token");
    const std::string client_id = string_field(body, "client_id");
    if (refresh.empty() || client_id.empty()) {
      return fxa_error(400, 108, "Missing parameters");
    }
    FxaConnection connection = open_connection(m_path, true);
    FxaTransaction transaction(connection.db);
    FxaStatement select(connection.db,
                        "SELECT uid, client_id, scope, session_id, expires_at, rotated_at, family_id "
                        "FROM oauth_tokens WHERE token_hash = ? AND kind = 'refresh'");
    select.bind_text(1, token_hash(refresh));
    if (!select.next()) {
      return fxa_error(400, 108, "Invalid refresh token");
    }
    const std::string uid = select.column_text(0);
    const std::string stored_client = select.column_text(1);
    const std::string scope = select.column_text(2);
    const std::string session_id = select.column_text(3);
    const std::int64_t expires_at = select.column_int64(4);
    const std::int64_t rotated_at = select.column_int64(5);
    const std::string family_id = select.column_text(6);
    const std::int64_t now = now_seconds();
    if (expires_at <= now) {
      return fxa_error(400, 108, "Invalid refresh token");
    }
    if (stored_client != client_id) {
      return fxa_error(400, 103, "Incorrect client id");
    }

    if (rotated_at != 0) {
      // A rotated refresh token was presented again. Treat it as token reuse
      // and revoke the whole family / sign-in session.
      if (!family_id.empty()) {
        FxaStatement remove(connection.db, "DELETE FROM oauth_tokens WHERE family_id = ?");
        remove.bind_text(1, family_id);
        remove.execute();
      }
      if (!session_id.empty()) {
        FxaStatement remove_tokens(connection.db, "DELETE FROM oauth_tokens WHERE session_id = ?");
        remove_tokens.bind_text(1, session_id);
        remove_tokens.execute();

        FxaStatement remove_session(connection.db, "DELETE FROM sessions WHERE id = ?");
        remove_session.bind_text(1, session_id);
        remove_session.execute();

        FxaStatement remove_devices(connection.db, "DELETE FROM devices WHERE session_id = ?");
        remove_devices.bind_text(1, session_id);
        remove_devices.execute();
      }
      transaction.commit();
      return fxa_error(400, 108, "Invalid refresh token");
    }

    // Rotate: invalidate the presented refresh token and issue a new one plus a
    // new access token in the same transaction.
    const std::string new_family = family_id.empty() ? random_hex(16) : family_id;
    const std::string access_token = random_token();
    const std::string refresh_token = random_token();
    FxaStatement mark(connection.db,
                      "UPDATE oauth_tokens SET rotated_at = ?, family_id = ? "
                      "WHERE token_hash = ? AND kind = 'refresh' AND rotated_at = 0");
    mark.bind_int(1, now);
    mark.bind_text(2, new_family);
    mark.bind_text(3, token_hash(refresh));
    mark.execute();
    if (sqlite3_changes(connection.db) != 1) {
      return fxa_error(400, 108, "Invalid refresh token");
    }

    FxaStatement access_insert(connection.db,
                               "INSERT INTO oauth_tokens(token_hash, uid, client_id, scope, kind, created_at, "
                               "expires_at, session_id, family_id) VALUES(?, ?, ?, ?, 'access', ?, ?, ?, ?)");
    access_insert.bind_text(1, token_hash(access_token));
    access_insert.bind_text(2, uid);
    access_insert.bind_text(3, stored_client);
    access_insert.bind_text(4, scope);
    access_insert.bind_int(5, now);
    access_insert.bind_int(6, now + kAccessTokenLifetime);
    access_insert.bind_text(7, session_id);
    access_insert.bind_text(8, new_family);
    access_insert.execute();

    FxaStatement refresh_insert(connection.db,
                                "INSERT INTO oauth_tokens(token_hash, uid, client_id, scope, kind, created_at, "
                                "expires_at, session_id, family_id) VALUES(?, ?, ?, ?, 'refresh', ?, ?, ?, ?)");
    refresh_insert.bind_text(1, token_hash(refresh_token));
    refresh_insert.bind_text(2, uid);
    refresh_insert.bind_text(3, stored_client);
    refresh_insert.bind_text(4, scope);
    refresh_insert.bind_int(5, now);
    refresh_insert.bind_int(6, now + kRefreshTokenLifetime);
    refresh_insert.bind_text(7, session_id);
    refresh_insert.bind_text(8, new_family);
    refresh_insert.execute();
    transaction.commit();

    return http::Response::json(200, nlohmann::json{{"access_token", access_token},
                                                    {"refresh_token", refresh_token},
                                                    {"scope", scope},
                                                    {"expires_in", kAccessTokenLifetime},
                                                    {"token_type", "bearer"}});
  }

  if (grant == "fxa-credentials") {
    auto session = authenticate_session(request);
    if (!session.has_value() || !session->has_value()) {
      return unauthorized();
    }
    const std::string scope = string_field(body, "scope");
    if (scope != kOldSyncScope) {
      return fxa_error(400, 109, "Invalid scope");
    }
    auto access = issue_access_token((*session)->uid, string_field(body, "client_id"), scope, (*session)->session_id);
    if (!access.has_value()) {
      return fxa_error(500, 999, "Token creation failed");
    }
    return http::Response::json(200, nlohmann::json{{"access_token", *access},
                                                    {"scope", scope},
                                                    {"expires_in", kAccessTokenLifetime},
                                                    {"token_type", "bearer"}});
  }

  return fxa_error(400, 109, "Unsupported grant type");
}

std::optional<http::Response> FxaService::handle_profile(const http::Request &request) {
  if (request.method != http::Method::Get) {
    return http::Response::text(405, "Method Not Allowed");
  }
  const auto header = request.header("authorization");
  if (!header.has_value() || !header->starts_with("Bearer ")) {
    return unauthorized();
  }
  auto account = account_by_access_token(std::string_view(*header).substr(7));
  if (!account.has_value() || !account->has_value()) {
    return unauthorized();
  }
  return http::Response::json(200, nlohmann::json{{"uid", (*account)->uid},
                                                  {"email", (*account)->email},
                                                  {"displayName", (*account)->username},
                                                  {"avatar", ""}});
}

std::optional<http::Response> FxaService::handle_session_status(const http::Request &request) {
  if (request.method != http::Method::Get) {
    return http::Response::text(405, "Method Not Allowed");
  }
  auto session = authenticate_session(request);
  if (!session.has_value() || !session->has_value()) {
    return unauthorized();
  }
  return http::Response::json(200, nlohmann::json::object());
}

std::optional<http::Response> FxaService::handle_session_destroy(const http::Request &request) {
  if (request.method != http::Method::Post) {
    return http::Response::text(405, "Method Not Allowed");
  }
  auto session = authenticate_session(request);
  if (!session.has_value() || !session->has_value()) {
    return unauthorized();
  }
  FxaConnection connection = open_connection(m_path, true);
  FxaTransaction transaction(connection.db);
  const std::string session_id = !(*session)->session_id.empty() ? (*session)->session_id : (*session)->id;
  if (!(*session)->token_hash.empty()) {
    FxaStatement remove(connection.db, "DELETE FROM oauth_tokens WHERE token_hash = ? AND kind = 'refresh'");
    remove.bind_text(1, (*session)->token_hash);
    remove.execute();
  } else {
    FxaStatement remove(connection.db, "DELETE FROM sessions WHERE id = ?");
    remove.bind_text(1, (*session)->id);
    remove.execute();
  }
  if (!session_id.empty()) {
    // Revoke every token and device belonging to this sign-in session.
    FxaStatement tokens(connection.db, "DELETE FROM oauth_tokens WHERE session_id = ?");
    tokens.bind_text(1, session_id);
    tokens.execute();

    FxaStatement devices(connection.db, "DELETE FROM devices WHERE session_id = ?");
    devices.bind_text(1, session_id);
    devices.execute();
  }
  transaction.commit();
  return http::Response::json(200, nlohmann::json::object());
}

std::optional<http::Response> FxaService::handle_account_status(const http::Request &request) {
  if (request.method != http::Method::Get) {
    return http::Response::text(405, "Method Not Allowed");
  }
  const auto uid = request.query_param("uid");
  if (!uid.has_value()) {
    return fxa_error(400, 108, "Missing uid");
  }
  auto account = account_by_uid(*uid);
  return http::Response::json(200, nlohmann::json{{"exists", account.has_value() && account->has_value()}});
}

std::optional<http::Response> FxaService::handle_devices(const http::Request &request) {
  if (request.method != http::Method::Get) {
    return http::Response::text(405, "Method Not Allowed");
  }
  auto session = authenticate_session(request);
  if (!session.has_value() || !session->has_value()) {
    return unauthorized();
  }
  FxaConnection connection = open_connection(m_path, true);
  FxaStatement select(connection.db, "SELECT id, name, type, created_at FROM devices WHERE uid = ?");
  select.bind_text(1, (*session)->uid);
  nlohmann::json devices = nlohmann::json::array();
  while (select.next()) {
    devices.push_back(nlohmann::json{
        {"id", select.column_text(0)},
        {"name", select.column_text(1)},
        {"type", select.column_text(2)},
        {"createdAt", select.column_int64(3)},
        {"availableCommands", nlohmann::json::object()},
        {"pushEndpointExpired", false},
        {"isCurrentDevice", false},
        {"location",
         nlohmann::json{{"city", nullptr}, {"country", nullptr}, {"state", nullptr}, {"stateCode", nullptr}}},
        {"lastAccessTime", nullptr}});
  }
  return http::Response::json(200, devices);
}

std::optional<http::Response> FxaService::handle_device(const http::Request &request) {
  if (request.method != http::Method::Post) {
    return http::Response::text(405, "Method Not Allowed");
  }
  auto session = authenticate_session(request);
  if (!session.has_value() || !session->has_value()) {
    return unauthorized();
  }
  const auto body = nlohmann::json::parse(request.body, nullptr, false);
  if (body.is_discarded() || !body.is_object()) {
    return fxa_error(400, 107, "Invalid JSON body");
  }
  const std::string name = string_field(body, "name", "Firefox");
  const std::string type = string_field(body, "type", "desktop");
  std::string id = random_hex(16);
  if (body.contains("id") && !body["id"].is_null()) {
    if (!body["id"].is_string()) {
      return fxa_error(400, 108, "Invalid device id");
    }
    const std::string requested = body["id"].get<std::string>();
    if (!requested.empty()) {
      id = requested;
    }
  }
  if (!is_valid_device_id(id)) {
    return fxa_error(400, 108, "Invalid device id");
  }
  const std::string session_id = !(*session)->session_id.empty() ? (*session)->session_id : (*session)->id;
  FxaConnection connection = open_connection(m_path, true);
  FxaTransaction transaction(connection.db);
  // The client owns the device id, so a re-registration updates the existing row
  // instead of creating a duplicate. The WHERE clause keeps the upsert from
  // touching a device owned by another account, even under concurrency.
  FxaStatement insert(connection.db,
                      "INSERT INTO devices(id, uid, name, type, created_at, session_id) VALUES(?, ?, ?, ?, ?, ?) "
                      "ON CONFLICT(id) DO UPDATE SET name = excluded.name, type = excluded.type, "
                      "session_id = excluded.session_id WHERE devices.uid = excluded.uid");
  insert.bind_text(1, id);
  insert.bind_text(2, (*session)->uid);
  insert.bind_text(3, name);
  insert.bind_text(4, type);
  insert.bind_int(5, now_seconds());
  insert.bind_text(6, session_id);
  insert.execute();
  if (sqlite3_changes(connection.db) == 0) {
    return fxa_error(400, 108, "Device id already in use");
  }
  std::int64_t created_at = now_seconds();
  FxaStatement select(connection.db, "SELECT created_at FROM devices WHERE id = ?");
  select.bind_text(1, id);
  if (select.next()) {
    created_at = select.column_int64(0);
  }
  transaction.commit();
  return http::Response::json(200, nlohmann::json{{"id", id},
                                                  {"name", name},
                                                  {"type", type},
                                                  {"createdAt", created_at},
                                                  {"availableCommands", nlohmann::json::object()},
                                                  {"pushEndpointExpired", false}});
}

std::optional<http::Response> FxaService::handle_oauth_destroy(const http::Request &request) {
  if (request.method != http::Method::Post) {
    return http::Response::text(405, "Method Not Allowed");
  }
  const auto body = nlohmann::json::parse(request.body, nullptr, false);
  if (body.is_discarded() || !body.is_object()) {
    return fxa_error(400, 107, "Invalid JSON body");
  }
  const std::string token = string_field(body, "token", string_field(body, "refresh_token"));
  if (!token.empty()) {
    FxaConnection connection = open_connection(m_path, true);
    FxaStatement remove(connection.db, "DELETE FROM oauth_tokens WHERE token_hash = ?");
    remove.bind_text(1, token_hash(token));
    remove.execute();
  }
  return http::Response::json(200, nlohmann::json::object());
}

std::optional<http::Response> FxaService::handle_token_server(const http::Request &request) {
  if (request.method != http::Method::Get) {
    return http::Response::text(405, "Method Not Allowed");
  }
  const auto header = request.header("authorization");
  if (!header.has_value() || !header->starts_with("Bearer ")) {
    return unauthorized();
  }
  const std::string_view access_token = std::string_view(*header).substr(7);
  {
    FxaConnection connection = open_connection(m_path, true);
    FxaStatement select(connection.db, "SELECT scope FROM oauth_tokens WHERE token_hash = ? "
                                       "AND kind = 'access' AND expires_at > ?");
    select.bind_text(1, token_hash(access_token));
    select.bind_int(2, now_seconds());
    if (!select.next() || !scope_has_oldsync(select.column_text(0))) {
      return unauthorized();
    }
  }
  auto account = account_by_access_token(access_token);
  if (!account.has_value() || !account->has_value()) {
    return unauthorized();
  }

  const std::string fxa_uid = (*account)->uid;
  const auto full_hash = crypto::hmac_sha256_hex(m_settings.fxa_metrics_hash_secret, fxa_uid);
  const std::string hashed_fxa_uid = full_hash.substr(0, 32);
  const std::string hashed_device_id =
      crypto::hmac_sha256_hex(m_settings.fxa_metrics_hash_secret, full_hash + "none").substr(0, 32);

  const std::string fxa_kid = key_id_from_key_b((*account)->created_at, (*account)->key_b);

  const hawk::MakeTokenPlaintext plaintext{
      .node = request.base_url(),
      .fxa_kid = fxa_kid,
      .fxa_uid = fxa_uid,
      .hashed_device_id = hashed_device_id,
      .hashed_fxa_uid = hashed_fxa_uid,
      .expires = static_cast<std::uint64_t>(now_seconds() + static_cast<std::int64_t>(m_settings.token_duration)),
      .uid = static_cast<std::int64_t>((*account)->linux_uid),
      .tokenserver_origin = "rust",
  };
  auto token = hawk::make_token(plaintext, m_settings.master_secret);
  if (!token.has_value()) {
    return fxa_error(500, 999, "Token generation failed");
  }

  return http::Response::json(
      200, nlohmann::json{
               {"id", token->id},
               {"key", token->derived_secret},
               {"uid", (*account)->linux_uid},
               {"api_endpoint", request.base_url() + "/1.5/" + std::to_string((*account)->linux_uid)},
               {"duration", m_settings.token_duration},
               {"hashed_fxa_uid", hashed_fxa_uid},
               {"hashalg", "sha256"},
               {"node_type", "sqlite"},
           });
}

} // namespace ffsync

# ffsyncd — Security Design Report

**Scope:** authentication and authorization design, the Firefox login flow, storage
access control, cryptographic construction, transport/process hardening, deployment
requirements, intentional non-goals, and security mechanisms added during the review
cycle. Current as of v0.2.0 plus refresh-token rotation.

**Related documents:** `README.md` (usage and configuration), `SERVER_CONFIG.md`
(web server and TLS setup), `CLIENT_CONFIG.md` (Firefox setup), `BUG_REPORT.md`
(security review findings and their fixes; gitignored).

---

## 1. Executive summary

`ffsyncd` is a C++23 FastCGI responder that implements a minimal
Firefox-Accounts-compatible identity provider and a Sync 1.5 storage server. It:

* authenticates users against **Linux accounts via PAM**;
* creates per-user FxA accounts lazily on the first successful login;
* issues OAuth-style authorization codes and tokens with **PKCE S256**;
* delivers the Sync scoped key as an **ECDH-ES/A256GCM JWE** encrypted to the
  browser's ephemeral public key;
* mints **tokenlib/HAWK** credentials at `/1.0/sync/1.5`;
* authenticates storage requests with **HAWK** (FxA flow) or **HTTP Basic/PAM**
  (direct clients);
* stores data in two local **SQLite** databases keyed by Linux uid / FxA uid.

The security model is deliberately small and boundaries are explicit:

1. **The FastCGI Unix socket is the trust boundary.** The process never opens a
   network port or terminates TLS. A front-end web server (nginx/Apache) owns TLS,
   client connections, and HTTP framing.
2. **The Linux account database (PAM/NSS) is the identity authority.** No password
   is stored, hashed, or derived by `ffsyncd`; passwords are only passed to PAM and
   then wiped from application-owned buffers.
3. **`master_secret` is the token-signing root of trust.** It lives only in a
   root-owned, service-group-readable configuration file and signs all
   tokenlib/HAWK tokens.
4. **The server implements the minimum feature set Firefox Desktop needs to sign
   in and sync.** Features such as 2FA/MFA, remote authentication, account
   recovery, pairing, and push/device commands are intentionally absent (see
   §11).

The code has been through two review passes; every finding was fixed and covered
by regression tests (see §14 and `BUG_REPORT.md`).

---

## 2. Architecture and trust boundaries

```
                    TLS (terminated by nginx/Apache)
  Firefox  ─────────────────────────────────────────────►  web server
                                                              │
                                     FastCGI over Unix socket │ (mode 0660)
                                                              ▼
                                              ┌──────────────────────────────┐
                                              │          ffsyncd             │
                                              │  FastCGI workers (bounded)   │
                                              │     │            │           │
                                              │  FxA service   Sync handlers │
                                              │     │            │           │
                                              │  PAM/NSS      SQLite (sync)  │
                                              │     │                        │
                                              │  fxa.sqlite3                 │
                                              └──────────────────────────────┘
```

### 2.1 Trusted components

| Component | Role | Security dependency |
|---|---|---|
| Front-end web server | Terminates TLS, forwards requests over the Unix socket, sets CGI parameters (`REMOTE_ADDR`, `SERVER_NAME`, `SERVER_PORT`, `REQUEST_SCHEME`/`HTTPS`, `HTTP_*`, `CONTENT_TYPE`, `CONTENT_LENGTH`) | Must be trusted; must not proxy the socket to untrusted users; must set the CGI identity values correctly |
| FastCGI socket | Only transport endpoint | Mode `0660` (default), owned by service group; located in a service-controlled runtime directory (`/run/ffsyncd`, mode `0750` under systemd) |
| `/etc/ffsyncd.conf` | Contains `master_secret` and all settings | Must be `0600` or `0640` with a restricted group; packaged as `root:ffsyncd 0640` |
| Linux accounts / PAM (`/etc/pam.d/<pam_service>`) | Identity and password verification | `pam_unix` needs access to `/etc/shadow` (service user is added to `shadow` group by the package) |
| `master_secret` | Signs tokenlib/HAWK tokens | Compromise allows forging HAWK tokens for arbitrary Linux uids; rotation invalidates all issued tokens |
| SQLite files | Sync data and FxA accounts/tokens | Filesystem permissions only (no at-rest encryption); loss exposes account key material and data |
| `fxa_metrics_hash_secret` | Keyed hashing of uid/device metrics | Defaults to `master_secret`; compromise weakens metric hash secrecy only |

### 2.2 Server identity and URL derivation

* The public origin is derived per request from FastCGI `SERVER_NAME`,
  `SERVER_PORT`, and `REQUEST_SCHEME`/`HTTPS`.
* `SERVER_NAME` is validated (`http::is_valid_server_name`: 1–255 chars of
  alphanumerics, `.`, `-`, `_`, `:`, `[`, `]`) and the scheme must be `http` or
  `https`; invalid values fall back to `http://localhost` rather than being
  reflected into URLs.
* IPv6 literals in `Host` headers are parsed correctly (`http::port_from_host` /
  `host_without_port`), including the no-port default case.
* The advertised endpoints in `/.well-known/fxa-client-configuration` and
  token-server responses use this origin. The OpenID/OIDC discovery endpoint is
  intentionally not provided; only the FxA-specific configuration document is
  served.

### 2.3 Assumptions and out-of-scope threats

`ffsyncd` assumes:

* TLS is terminated by the front-end web server. Plain HTTP is only for local
  testing (`identity.fxaccounts.allowHttp` is a Firefox-side preference). Basic
  credentials and FxA passwords are never protected by `ffsyncd` itself.
* The FastCGI socket is reachable only by the web server and the service. The
  socket is never bound to a TCP address, and the deployment guide requires
  keeping it private (F15 hardening adds atomic temp-bind + `rename()` with a
  restrictive `umask()` to avoid permission/race windows at startup).
* The local filesystem protects the config, socket, and database files. Other
  local users must not be able to read `/etc/ffsyncd.conf` or the SQLite files,
  or connect to the socket.
* The host clock is reasonably correct (HAWK timestamps allow ±60 s; token
  lifetimes are based on wall-clock seconds).
* PAM and NSS behave as configured; account expiry/lockout is enforced by
  `pam_acct_mgmt()` (and underlying PAM modules), not by a local password
  database.
* A compromised web server or a local root/`ffsyncd` user can already act as the
  service and is not defended against in-process.

---

## 3. Login flow (Firefox Desktop)

### 3.1 High-level sequence

1. **Discovery.** Firefox fetches `/.well-known/fxa-client-configuration` from the
   configured root (`identity.fxaccounts.autoconfig.uri`). The document points
   auth/oauth/profile/token-server bases at the request's own origin.
2. **Content page.** Firefox opens the bundled sign-in page served at `/`. The
   page is static HTML/JS; it asks for a Linux username and password and uses the
   standard FxA WebChannel messages.
3. **OAuth start.** Firefox starts OAuth with PKCE (`code_challenge` +
   `code_challenge_method=S256`), a `state`, a `scope`, a `client_id`, and an
   ephemeral `keys_jwk` (public P-256 JWK) delivered through page parameters.
4. **Credential submission.** The page sends `fxaccounts:can_link_account` over
   the WebChannel, then `POST /fxa/login` (form-urlencoded) with username,
   password, and the OAuth parameters. The POST is same-origin and body-carried;
   no cookie or pre-existing browser session is involved.
5. **PAM verification.** `PamAuthenticator` calls `pam_start()` for the configured
   service, `pam_authenticate()`, `pam_acct_mgmt()`, and `pam_end()`. Expired or
   locked accounts are rejected by `pam_acct_mgmt()`. A successful login resolves
   the Linux uid via `getpwnam_r()`.
6. **Account/session/code creation.** On success the server lazily creates the
   FxA account (if new), creates a login session, and creates a single-use
   authorization code bound to the client id, PKCE challenge, scope, and session.
   The JSON response contains `uid`, `email`, `session_token`, `code`, and the
   echoed `state`.
7. **WebChannel completion.** The page stores the login result in
   `sessionStorage` and navigates to `/settings`, where the user picks Sync
   engines. The page emits `fxaccounts:login` (uid, email, sessionToken,
   verified=true, authAt, services/engines) and `fxaccounts:oauth_login`
   (code, state, action, offered/declined engines) over the WebChannel.
8. **Token exchange.** Firefox calls `POST /v1/oauth/token` with
   `grant_type=authorization_code`, `code`, `client_id`, and `code_verifier`.
   The server verifies the PKCE S256 digest, the client id, expiry, and single
   use, then atomically marks the code used and issues an access token, a refresh
   token, and (if a `keys_jwk` was supplied) `keys_jwe` containing the scoped
   Sync key.
9. **Token server.** Firefox calls `GET /1.0/sync/1.5` with
   `Authorization: Bearer <access_token>`. The server requires an unexpired
   access token carrying the `https://identity.mozilla.com/apps/oldsync` scope and
   returns a tokenlib/HAWK ticket (`id`, `key`, `uid` = Linux uid, `api_endpoint`,
   `duration`, `hashed_fxa_uid`, `hashalg`, `node_type`, …).
10. **Sync.** Storage calls at `/1.5/{uid}/...` use HAWK authentication. The HAWK
    token is bound to the numeric Linux uid from the token payload.
11. **Logout.** `/v1/session/destroy` (authenticated by the session token or a
    refresh token) deletes the session and its associated tokens/devices;
    `/v1/oauth/destroy` and `/v1/destroy` delete a token by hash if the token
    value is known.

### 3.2 `/fxa/login` validation rules

In order, `handle_login()` enforces:

1. Method must be `POST` (else 405).
2. Per-IP login throttle check (`429` with `Retry-After` while cooling down).
3. Form body parses cleanly; malformed percent-encoding is rejected
   (`400 Invalid form body`) instead of silently dropping fields.
4. Username is non-empty and limited to `[A-Za-z0-9._-]`; password is non-empty.
   NUL bytes are rejected in PAM path; form values are decoded.
5. Password is verified via PAM; failure is counted by the throttle and returns
   `401` with a generic `Unauthorized` body. A missing authenticator (a server
   misconfiguration) returns `500` without counting against the IP.
6. PKCE challenge must be exactly 43 base64url characters and
   `code_challenge_method` must be `S256`; otherwise `400` before any account row
   is created.
7. `client_id`, if present, must equal the configured `fxa_client_id`
   (`5882386c6d801776` by default); otherwise `400`. Absent/empty uses the
   configured id.
8. `redirect_uri`, if present, must be an absolute `http(s)://` URL without
   control characters/whitespace; otherwise `400`. The server does not perform
   redirects; the value is only validated.
9. Account lookup/creation, session creation, and authorization-code creation
   happen only after the above checks. Each step returns a generic `500` on
   internal failure; no password or token details are reflected in errors.

`handle_login()` response is returned only to the same-origin page that requested
it; it does not set cookies. The `state` value is echoed unchanged for the
WebChannel client to verify.

### 3.3 `/fxa/cli-login` (CLI helper)

`POST /fxa/cli-login` accepts JSON `{"username", "password"}` and, after the same
PAM verification and per-IP throttle, creates a session and directly returns
`uid`, `email`, `session_token`, `access_token`, `refresh_token`, `key_a`,
`key_b`, `key_id`, and `expires_in` (scope `oldsync`). It is a convenience path for
command-line clients; it does not involve PKCE. `keys_jwk`/scoped-key JWE is not
part of this path. The password copy and JSON password member are wiped after use.

### 3.4 Login throttling

`LoginThrottle` is shared by Basic storage auth, `/fxa/login`, and
`/fxa/cli-login`:

* Keyed by the FastCGI `REMOTE_ADDR` value (or the string `unknown` when empty);
  `X-Forwarded-For` is **not** consulted (the front-end proxy must supply the
  real client address as `REMOTE_ADDR`).
* First 3 failures are allowed; from the 3rd failure onward the IP enters an
  exponential cooldown: 30 s, 60 s, 120 s, … capped at 3600 s.
* A successful authentication clears the bucket for that IP.
* While cooling down, even valid credentials are rejected with `429` and
  `Retry-After`; `/fxa/login` and `/fxa/cli-login` use FxA-shaped JSON errors and
  Basic storage uses the Weave error body plus `Retry-After`.
* Entry lifetime is 24 hours; pruning runs at most once per 30 seconds and only
  when the table is above 1024 entries. The table is capped at 65 536 entries:
  non-blocking entries are discarded first, then a batch of the oldest entries
  is evicted when required. This keeps memory bounded and avoids O(n) work on
  every request while preserving throttling for active attackers.
* 2FA/MFA is not an option here; the throttle and PAM account policy are the only
  brute-force controls (see §11).

### 3.5 Session token

* Generated as 32 random bytes (64 hex characters) from OpenSSL `RAND_bytes`.
* The stored credentials are derived with HKDF-SHA256 over the token bytes using
  info `identity.mozilla.com/picl/v1/sessionToken` (96 bytes output):
  `sessions.id` = first 32 bytes hex, `sessions.key` = next 32 bytes hex. The raw
  session token is never stored.
* `Authorization: Bearer fxs_<id>` authenticates session endpoints (`/v1/session/*`,
  `/v1/account/*`). The derived session `key` also supports HAWK-style session
  authentication (`Hawk id=<id> ...`) for compatibility.
* A refresh token used as a `Bearer` token also authenticates session endpoints
  (needed by `fxa-client` for device registration and `fxa-credentials`).
* Sessions expire after 30 days (`kSessionLifetime`), enforced both in
  `session_by_id()` at authentication time and by opportunistic deletion in
  `purge_expired_rows()` (which also removes expired authorization codes and
  tokens).
* Sessions carry a `session_id` link into `oauth_codes`, `oauth_tokens`, and
  `devices`; destroying a session revokes that session's access/refresh tokens
  and registered devices. Existing databases are migrated with `ALTER TABLE` on
  startup when the columns are missing.

---

## 4. OAuth, PKCE, scoped keys, and HAWK credential issuance

### 4.1 Authorization codes

* 16 random bytes hex (32 hex characters), stored in `oauth_codes` with uid,
  client id, scope, PKCE challenge, base64url `keys_jwk`, creation time, `used`,
  and `session_id`.
* Lifetime: **600 seconds** (ten minutes).
* Bound to the `client_id` used at login (must match at exchange) and to the
  PKCE S256 challenge.
* PKCE verification requires the 43-character base64url challenge and
  `base64url_nopad(SHA256(code_verifier)) == challenge`.
* Single use is enforced inside a `BEGIN IMMEDIATE` transaction with
  `UPDATE oauth_codes SET used = 1 WHERE code = ? AND used = 0` and a
  `sqlite3_changes() == 1` check.
* Issuance is atomic: the access token hash, refresh token hash, and the `used`
  flag are written in the same transaction. A failure rolls back the code
  consumption instead of burning the code with no tokens.
* `keys_jwk` is decoded and JWE-encrypted **before** the code is marked used; an
  invalid JWK or encryption failure returns `400 Invalid keys_jwk` and leaves the
  code redeemable. JWK members are type-checked so malformed JSON types return
  `400` rather than `500`.

### 4.2 Access and refresh tokens

* Both are 32 random bytes encoded base64url without padding (43 chars).
* Only `SHA-256(token)` hex is stored (`oauth_tokens.token_hash`); the database
  never contains usable access/refresh tokens.
* Access tokens: `kind = 'access'`, lifetime **6 hours**, carry uid, client id,
  scope, and session id.
* Refresh tokens: `kind = 'refresh'`, lifetime **30 days**, used by
  `fxa-client` as a bearer credential for `fxa-credentials`/device endpoints.
* Refresh tokens are **single-use and rotated on every refresh**:
  * Each `refresh_token` grant invalidates the presented token (`rotated_at` is
    set and the row is kept as a tombstone), inserts a new refresh token with a
    fresh 30-day expiry in the same transaction, and returns it alongside a new
    access token. Tokens are linked by a `family_id` (inherited across
    rotations) and a `session_id`.
  * Presenting an already-rotated refresh token is treated as reuse: the whole
    token family (and session tokens/devices/session row when a session id is
    present) is revoked and `400 Invalid refresh token` is returned. Rotated
    tokens are also rejected when used as a Bearer session credential.
  * A wrong `client_id` is rejected before rotation; an expired token is
    rejected without rotation. Expired tombstones are removed by the periodic
    purge. There is no reuse grace window (see residual risks).
* Token exchange grants:
  * `authorization_code`: validates code, client id, PKCE, expiry, single use; issues
    access + refresh tokens (sharing a `family_id`) and optional `keys_jwe`.
  * `refresh_token`: requires matching client id and an unrotated, unexpired
    refresh token; rotates it and issues new access + refresh tokens with the
    stored scope and session id; returns `token_type: "bearer"` and the new
    `refresh_token`.
  * `fxa-credentials`: requires a valid session bearer (session token or refresh
    token); requires the requested scope to be exactly the oldsync scope; issues
    an access token for that scope and session id.
* All token responses include `token_type: "bearer"` and `expires_in`.

### 4.3 Scoped keys and JWE

The scoped key is generated per account and delivered only encrypted to the
client's ephemeral `keys_jwk`:

* Account key material: `key_a` and `key_b` are independent random 32-byte values
  (base64url, 43 chars); `scoped_key` is 64 random bytes (base64url, 86 chars).
  They are **not derived from the password** (PAM owns password verification and
  password changes are out of scope). This means changing a Linux password does
  not invalidate Sync keys.
* Key identifier: canonical
  `created_at + "-" + base64url(SHA256(key_b)[:16])`, used consistently for
  `accounts.scoped_kid`, `/fxa/cli-login`'s `key_id`, and the token server's
  `fxa_kid`. `created_at` is sampled once per account creation.
* Scoped-key document:
  `{"https://identity.mozilla.com/apps/oldsync": {"scope": "...",
  "kid": scoped_kid, "kty": "oct", "k": scoped_key}}`.
* JWE algorithm (`jwe.cpp`):
  * ECDH-ES on P-256 (`prime256v1`) with an ephemeral key generated per
    encryption.
  * Concat KDF with SHA-256 and JWA parameters (algorithm `A256GCM`, party info
    empty, 256-bit key).
  * AES-256-GCM with a random 12-byte IV and 16-byte tag; the base64url header is
    AAD.
  * Compact serialization `header..iv.ciphertext.tag` using unpadded base64url.
  * Decryption (used by tests/tools) validates IV/tag lengths and header
    algorithm/encryption, and rejects wrong keys/tampering.
* An empty plaintext round-trips; AES-GCM output buffers and the final block are
  handled without out-of-bounds pointers; non-string JWK members are rejected
  without exceptions.

### 4.4 Token server and tokenlib/HAWK ticket

`GET /1.0/sync/1.5`:

* Requires `Authorization: Bearer <access_token>` where the token is an
  unexpired `access` token whose scope contains
  `https://identity.mozilla.com/apps/oldsync`. Tokens with other/empty scopes
  are rejected (`401`).
* Resolves the account and builds a tokenlib plaintext:
  `node` = request origin, `fxa_uid`, `fxa_kid` (canonical id), `uid` = Linux
  uid, `hashed_fxa_uid` / `hashed_device_id` (HMAC-SHA256 keyed with
  `fxa_metrics_hash_secret`, truncated to 32 hex chars; device hash currently
  uses the fixed `"none"` component because token server requests carry no device
  id), `expires = now + token_duration`, `tokenserver_origin = "rust"`, plus a
  random 3-byte hex `salt`.
* Signing:
  * `signing_key = HKDF-SHA256(master_secret, salt="", info="services.mozilla.com/tokenlib/v1/signing")`.
  * `signature = HMAC-SHA256(signing_key, serialized_payload_json)`.
  * Token `id = base64url(payload_json || signature)` (padded base64url; strict
    decoding is applied on receipt).
  * Derived request secret:
    `HKDF-SHA256(master_secret, salt=payload.salt,
    info="services.mozilla.com/tokenlib/v1/derive/" + id)` encoded base64url.
* Response fields: `id`, `key` (derived secret), `uid` (Linux uid),
  `api_endpoint` = origin + `/1.5/<uid>`, `duration`, `hashed_fxa_uid`,
  `hashalg: "sha256"`, `node_type: "sqlite"`.
* `token_duration` defaults to 3600 s and is configurable; configuration caps it
  at 10 years and rejects zero. `master_secret` rotation invalidates all tickets
  (clients re-request one).

### 4.5 HAWK request authentication

Storage requests authenticate with `Authorization: Hawk ...` (or Basic, §5.1).
`Application::authenticate` extracts the token id, verifies the tokenlib ticket
and then verifies the request MAC (`hawk::authenticate`):

1. **Header parsing**: `Hawk ` prefix, comma/space separated key=value pairs;
   quoted values support backslash escapes; required `id`, `ts`, `nonce`, `mac`.
2. **Ticket verification**: base64-decode `id` (strict canonical base64; rejects
   non-zero trailing bits), check size > 32, verify HMAC-SHA256 signature with the
   signing key in constant time, parse the JSON payload with strict field types
   (`expires` number, `node`/`salt` strings, `uid` unsigned integer), and reject
   expired tickets (`expires <= now`). Unknown JSON types in a malformed ticket
   are handled by the signature check.
3. **Timestamp**: `ts` must be within ±60 seconds of server time (leeway was
   tightened from a multi-week value to 60 s during review).
4. **MAC normalization**: `hawk.1.header\n<ts>\n<nonce>\n<METHOD>\n<resource>\n<host>\n<port>\n<hash>\n<ext>\n`
   where method is uppercased, host lowercased (bracket-aware IPv6 parsing,
   default ports 80/443), resource is raw path + `?query` as received, `hash`
   and `ext` are included. The HMAC is compared against the decoded `mac` in
   constant time.
5. **Payload hash**: if the client supplied `hash=`, the server verifies it
   against the request body and Content-Type using HAWK's
   `hawk.1.payload\n<content-type>\n<body>` SHA-256 base64 form; for compatibility
   the no-content-type spelling (`hawk.1.payload\n\n<body>`) is also accepted.
   An empty hash is allowed (no payload integrity claim).
6. **Replay protection**: a bounded, thread-safe `NonceCache` records
   `(id, ts, nonce)` for the leeway window (60 s). Replays are rejected. The
   cache is capped at 65 536 entries; when full it evicts expired entries and then
   a batch of old ones instead of rejecting all traffic (an outage bug fixed in
   review).
7. **Identity binding**: the authenticated identity is the ticket's Linux `uid`
   (`username` is empty in this path). The request path segment must equal that
   uid (`path_identifies_user()`); HAWK tokens can never address another user's
   storage or authenticate via username.

### 4.6 Endpoint authorization matrix (FxA surface)

| Endpoint | Method | Authentication | Notes |
|---|---|---|---|
| `/.well-known/fxa-client-configuration` | any handled GET | Public | Origin derived from validated request identity |
| `/` | GET | Public | Static sign-in page |
| `/settings` | GET | Public | Static engine-selection page |
| `/fxa/login` | POST | Linux password (PAM) + throttle + PKCE/client/redirect validation | Creates session + code; no cookies |
| `/fxa/cli-login` | POST | Linux password (PAM) + throttle | CLI helper; returns tokens directly; no PKCE |
| `/v1/oauth/token` | POST | Per-grant (code+PKCE, refresh+client, session bearer for fxa-credentials) | Token issuance |
| `/v1/destroy`, `/v1/oauth/destroy` | POST | Possession of token value in body | Deletes matching token hash (no other auth) |
| `/v1/profile` | GET | Bearer access token | Returns uid/email/displayName/avatar |
| `/v1/session/status` | GET | Session auth (`fxs_`, refresh bearer, Hawk session) | Liveness check |
| `/v1/session/destroy` | POST | Session auth | Deletes session/tokens/devices for that session |
| `/v1/account/status?uid=` | GET | Public | Existence oracle keyed by FxA uid |
| `/v1/account/devices` | GET | Session auth | Lists devices for account |
| `/v1/account/device` | POST | Session auth | Upsert device; client-supplied id checked against ownership |
| `/1.0/sync/1.5` | GET | Bearer access token with oldsync scope | Issues HAWK ticket |

All FxA handlers enforce their HTTP method (405 otherwise). Unknown routes return
404; unauthenticated/invalid FxA requests return `401` with a generic JSON error.
Method checks were added across the FxA surface in review (F38). No OpenID/OIDC
discovery endpoint is served: `/.well-known/openid-configuration` is not routed
and returns 404, since OpenID is not used by the login flow.

Storage routes (`/1.5/{uid-or-username}/...`) accept HAWK or Basic; the content
endpoints `GET /__heartbeat__`, `/__lbheartbeat__`, `/__version__` are public and
read-only. Heartbeat reports database health and quota configuration; version
reports version/source/commit (static).

---

## 5. Storage authentication, authorization, and protocol protections

### 5.1 HTTP Basic / PAM path

For clients that do not use the FxA flow:

* `Authorization: Basic <base64>` is parsed strictly: scheme match
  (case-insensitive), optional whitespace trim, strict base64 decode (canonical
  trailing bits; both standard and URL-safe alphabets accepted), rejection of
  embedded NUL, split into `username:password` with non-empty username.
* The decoded buffer is overwritten with `explicit_bzero` on every exit path
  (`BufferWipe`); `BasicCredentials` wipes the password in its move-assignment
  and destructor.
* If the username/password fail PAM, the attempt is counted by `LoginThrottle`
  (per `REMOTE_ADDR`); while throttled the server returns `429` with
  `Retry-After`. Successful auth clears the bucket.
* The resolved identity is the Linux username + uid. The request path segment
  must match the uid numerically or the username string
  (`path_identifies_user`); the storage operations use the resolved `uid` from
  the identity, not the path text, so a path username cannot redirect data.
* `WWW-Authenticate: Basic realm="ffsync", charset="UTF-8"` is returned with
  auth errors.
* `StaticAuthenticator` exists only for tests (constant-time password equality);
  production uses `PamAuthenticator`, which rejects empty username/password and
  embedded NULs, verifies `pam_authenticate` + `pam_acct_mgmt`, and maps
  `getpwnam_r` lookup failures to `500` while an unknown user maps to `401`.

### 5.2 Storage isolation

* Sync data is keyed by the numeric Linux uid. Every storage query filters on
  `userid = ?`; all SQL uses bound parameters (no string concatenation of
  user data).
* FxA account uid is `SHA256(username)` truncated to 32 hex chars; the
  account's `linux_uid` is the Linux uid verified by PAM. HAWK tickets embed the
  Linux uid and are checked against the path uid.
* Basic clients may address storage as numeric uid or username; HAWK clients only
  as numeric uid.
* A mismatched path/user returns `400` (`conflicts with payload`) without
  disclosing the other user's data. Unknown collections/BSOs return `404` or
  empty responses per protocol.
* Collection and BSO IDs are restricted: collection `[A-Za-z0-9._-]` max 32
  chars; BSO id printable ASCII (0x20–0x7E) max 64 chars; `ids` lists up to 100
  ids; fields are range-checked (`sortindex` ±999999999, `ttl` non-negative and
  bounded) before integer conversion to prevent wraparound.
* JSON input is validated for types and allowed keys; unknown fields, malformed
  JSON, bad content types (415), duplicate IDs, and invalid sort/limit/offset
  parameters (400) are rejected. Integer overflow in unsigned JSON values is
  checked before conversion (sortindex/ttl).
* Precondition headers `X-If-Modified-Since` / `X-If-Unmodified-Since` are parsed
  as strict decimal seconds; conflicting headers are rejected; 304/412 responses
  include `X-Last-Modified`. Header values are emitted from controlled data only
  (no user text in response headers), and hop-by-hop headers are stripped.

### 5.3 Batch uploads

* Batches use the reference Sync 1.5 encoding: base64 of a decimal batch id,
  2-hour lifetime, stored in `batch_uploads` / `batch_upload_items`.
* Pending batches are purged on write transactions (expired by 2 h) and when a
  collection or all storage is deleted, so a later commit cannot resurrect
  deleted data.
* Append upserts merge field-by-field (`COALESCE(excluded.x, existing.x)`), so a
  partial update cannot erase previously staged fields.
* Commit applies all staged items atomically in the caller's transaction and
  deletes the batch.
* Batch creation creates the collection on demand (custom collections work as
  first write).
* Server-side limits: per-request `max_post_records`/`max_post_bytes`/
  `max_record_payload_bytes`, and per-collection total `max_total_records` /
  `max_total_bytes` (enforced on batch append in `do_append`, independently of
  `enable_quota`, returning `413`/Weave 17). Client-declared `X-Weave-*` headers
  are additionally checked but are not trusted as the only control.
* Quota (optional): `enable_quota` tracks per-user bytes/records; the counters
  are preserved while tracking is disabled; `enforce_quota` rejects writes over
  `max_quota_limit` with `403`/Weave 14.
* Collection deletion can require `X-Confirm-Delete: 1` (except `tabs`), and
  deletes remove pending batches and erect a tombstone.

### 5.4 Request limits and resource protection

| Limit | Default | Where enforced |
|---|---|---|
| FastCGI request body | 2.5 MiB + 4 KiB | `fastcgi::Server` rejects oversized stdin with `413` / Weave 17 |
| Post bytes / record payload | 2.5 MiB | Handler / batch validation |
| Post records per request | 100 | Handler |
| Total records per collection | 10 000 | Batch append (server-side) |
| Total bytes per collection | 250 MiB | Batch append (server-side) |
| Quota | 2000 MiB (opt-in) | SQLite quota checks |
| BSO id / collection length | 64 / 32 chars | Handler |
| IDs per request | 100 | Handler |
| FastCGI record content | 65 535 bytes | Framing |
| Connection timeout | 30 s (configurable 1–86400) | Socket `SO_RCVTIMEO`/`SO_SNDTIMEO` |
| Worker threads | CPU count (max 256) | Settings validation |
| Connection queue | `max(workers*8, 16)` | Accept loop backpressure |
| Nonce cache | 65 536 entries / 60 s window | HAWK auth |
| Login throttle table | 65 536 entries / 24 h entries | LoginThrottle |
| SQLite busy timeout | 5 s | SQLite connections |

Oversized FastCGI requests are rejected before handler invocation; accept errors
such as `EMFILE` back off instead of spinning; the connection queue applies
backpressure; storage and FxA SQLite connections use WAL mode, foreign keys, and
busy timeouts.

---

## 6. Cryptography and key management

### 6.1 Primitives

All cryptographic operations use OpenSSL libcrypto:

* SHA-256 (digests, token hashing, PKCE verification, key-id fingerprinting).
* HMAC-SHA256 (HAWK MACs, tokenlib ticket signatures, metrics hashing).
* HKDF-SHA256 (RFC 5869) implemented in `crypto.cpp` with explicit info/salt:
  tokenlib signing/derivation, session token id/key derivation.
* `RAND_bytes` for all random tokens, salts, keys, IVs, and ephemeral keys.
* Constant-time comparison for MACs, signatures, hashes, and static test
  passwords; length mismatches are rejected first.

### 6.2 Secrets and storage

| Secret / material | Storage | Protection / notes |
|---|---|---|
| User password | Never stored | Passed to PAM; wiped from app buffers/bodies |
| `master_secret` | `/etc/ffsyncd.conf` | Root-owned, mode 0600/0640 restricted group; signs all tokenlib tickets; rotation invalidates tickets |
| `fxa_metrics_hash_secret` | Config (defaults to master) | HMAC key for hashed uid/device identifiers |
| Account `key_a`/`key_b`/`scoped_key` | `fxa.sqlite3` accounts | Random per account; scoped key delivered only as JWE to client `keys_jwk` |
| Session token | Derived `sessions.id`/`sessions.key` in DB | Raw token never stored; 30-day expiry; bearer `fxs_<id>` |
| OAuth codes | `oauth_codes` | 10-min single-use; contains PKCE challenge and `keys_jwk` |
| Access/refresh tokens | SHA-256 hash only in DB | 6 h / 30 days; bearer values never stored |
| HAWK ticket | Stateless tokenlib token | Signed by master secret; contains uid, expiry, salt; derived request key |
| Device ids | `devices` table | Client-supplied or random; ownership enforced by uid; linked to session |

### 6.3 Encoding strictness

* Base64 decoding rejects invalid characters, rejects padding in wrong places,
  rejects malformed length/padding combinations, and **rejects non-zero unused
  trailing bits** (canonical encoding). This matters because HAWK derives keys
  from the raw token id and because PKCE/verify comparisons must be unambiguous.
* Hex decoding is case-insensitive and requires an even length.
* JSON is parsed with exceptions disabled; shapes/types are checked explicitly;
  malformed values fail closed.

---

## 7. Transport and process hardening

### 7.1 FastCGI server

* Finishes all TCP/TLS duties at the front-end; `ffsyncd` binds only an
  `AF_UNIX` `SOCK_STREAM` socket (or adopts an inherited listening descriptor
  with `fastcgi_listen_fd`, which must be a real descriptor ≥ 3).
* Socket creation: unique short temporary path in the same directory, restrictive
  `umask()` matching configured mode, `bind()`, `chmod()` to configured mode,
  `listen()`, then atomic `rename()`; removes the temp path on failures. Default
  socket mode `0660`; mode is validated ≤ `0777`.
* Record parsing enforces 8-byte headers, version 1, record content ≤ 65 535,
  correct padding consumption, request-id filtering for multiplexed connections,
  only `FCGI_RESPONDER`, keep-alive only when requested, unknown-role
  `END_REQUEST` with `FCGI_UNKNOWN_ROLE`.
* Request bodies accumulate up to `max_request_bytes` (413/Weave 17 on overflow);
  timeout via socket options; handlers are wrapped so C++ exceptions become a
  generic 500 without leaking details.
* CGI response encodes `Status`, response headers (hop-by-hop `connection`,
  `keep-alive`, `transfer-encoding`, `te`, `trailer`, `upgrade`,
  `proxy-connection`, `date`, `server` dropped), default `Content-Type`, and an
  explicit `Content-Length`. Request body and CGI body buffers are wiped after
  handling.
* CGI parameter mapping: `REQUEST_URI` preferred, else `SCRIPT_NAME` +
  `PATH_INFO`; `HTTP_*` become lower-case headers with `_` → `-`;
  `CONTENT_TYPE`/`CONTENT_LENGTH` mapped; Host synthesized from validated
  `SERVER_NAME`/`SERVER_PORT`/scheme only when absent. Duplicate headers with
  conflicting values are treated as absent, so two conflicting `Authorization`
  values cannot be used to select one arbitrarily. Header lookup is
  case-insensitive.
* `SERVER_NAME`/scheme validation at the boundary prevents CR/LF/quote/backslash
  injection into advertised URLs or JSON; IPv6 host parsing is bracket-aware;
  HTTP Basic/HAWK host normalization is consistent.
* Workers: bounded thread pool; bounded connection queue with condition-variable
  backpressure; `accept()` failures for resource exhaustion sleep 100 ms rather
  than busy-looping; `EINTR`/`ECONNABORTED` retried; clean shutdown closes the
  listening socket and unlinks the owned socket path.

### 7.2 Process lifecycle

* `-d` daemonization uses a status pipe so startup failures (including in
  `setsid`, second fork, `chdir`, `/dev/null` setup) are reflected in the original
  parent's exit status. Pipe fds are moved above stderr (`F_DUPFD` ≥ 3) and
  marked `FD_CLOEXEC` so stdio redirection cannot close them. `chdir("/")` after
  detach; standard streams redirected to `/dev/null`; config validation requires
  absolute database and socket paths (an empty/relative path would otherwise make
  SQLite use a temporary/foreign database).
* Signal handling uses `volatile std::sig_atomic_t` (async-signal-safe). A watcher
  thread notices shutdown flags and calls `server.shutdown()`; the main thread
  runs `serve()`.
* Configuration is read only from the config file; environment variables are
  ignored. Unknown keys are rejected. `master_secret` is required and must not be
  the example placeholder `CHANGE_ME`; values are bounded (worker threads ≤ 256,
  `token_duration` 1 s–10 years, timeout 1–86400 s, socket mode ≤ `0777`,
  `fastcgi_listen_fd` ≥ 3). Relative paths rejected; config parsing rejects
  malformed keys/values.

### 7.3 Deployment hardening (packaging)

* `ffsyncd-configure` generates a 32-byte random base64 `master_secret` from
  `/dev/urandom`, uses `umask 077`, writes via a temporary file and atomic `mv`,
  preserves an existing config unless `--force` is given. Root install:
  `root:ffsyncd 0640` when the `ffsyncd` group exists (so the web-server group
  does not get the secret), otherwise `root:root 0600`.
* systemd unit: dedicated user `ffsyncd`, primary group `www-data` (to share the
  socket with the web server), supplementary groups `shadow` (PAM read of
  `/etc/shadow`) and `ffsyncd` (config read), `RuntimeDirectory`/`StateDirectory`
  `/run/ffsyncd` and `/var/lib/ffsyncd` with mode `0750`, `NoNewPrivileges=true`,
  `PrivateTmp=true`, `ProtectHome=true`, `ProtectSystem=full`. SysV init script
  runs as the service user and sets up runtime/state directories with mode
  `0750`.
* Web server examples in `SERVER_CONFIG.md` pass `HTTP_AUTHORIZATION` explicitly
  and keep the socket local; TLS termination and HTTPS enforcement are the
  operator's responsibility. The README warns that credentials must never
  traverse plain HTTP (except the local-test `identity.fxaccounts.allowHttp`
  preference).

---

## 8. Password and secret handling

* **Passwords are never stored** by `ffsyncd`; they are not written to SQLite,
  logs, or files.
* **Wiping**:
  * Basic auth: decoded credentials buffer wiped on all exits; `BasicCredentials`
    wipes password on destruction/move.
  * FxA login and CLI login: form map `password` entry is wiped and erased;
    local password strings are wiped by `WipeOnExit`; JSON `password` member is
    wiped in place.
  * FastCGI: both the raw CGI body and the converted `http::Request::body` are
    wiped after each request handler returns; a body-too-large path clears the
    buffer before responding.
  * PAM conversation: copies the password (`strndup`) into PAM responses as
    required by the PAM API; the conversation context and password views refer to
    the short-lived request strings and are wiped by the above.
* **No logging**: errors are generic (`Invalid credentials`, `Unauthorized`,
  Weave numeric bodies); passwords, tokens, and token values are never logged.
* **No cookies or ambient browser credentials**: the login page sends credentials
  explicitly in a same-origin POST body; API authentication uses `Authorization`
  headers (Basic/Bearer/Hawk); nothing is stored in cookies. This removes
  cookie-based CSRF as an attack vector. The page keeps the login result in
  `sessionStorage` only long enough to drive the WebChannel flow and clears it
  after sync is enabled.
* **Page rendering**: static HTML/JS; user/request data is never interpolated into
  HTML (only `textContent` updates from static strings). JSON responses are
  produced by `nlohmann::json::dump()` (escaped), and newline-delimited responses
  are JSON lines. No state-changing GET endpoints.

---

## 9. Error handling and information exposure

* Internal exceptions in storage handlers are caught by `Application::handle()`
  and mapped to a generic `500` with Weave code `0`; FxA handlers return generic
  JSON errors (`{"code","errno","error","message"}`) without stack traces or
  credentials. `FxaService`/storage DB operations use `guard()`/`try` wrappers
  so exceptions become `DbError::Internal` rather than terminating workers.
* Errors don't distinguish unknown users from wrong passwords on login
  (`401 Unauthorized`), though `/fxa/login` validation errors do describe malformed
  request parameters (without secrets). Password-authentication failures feed the
  throttle.
* PAM and `getpwnam_r` internal errors map to `500`; unknown users to `401`.
* `GET /v1/account/status?uid=` is an intentional public existence check for
  FxA-compatible clients (uid is a username hash, not a secret). `/v1/destroy`
  and `/v1/oauth/destroy` act on possession of a token value (they delete only
  the matching hash). No user enumeration is possible through storage paths.
* `GET /__heartbeat__` returns database health intentionally; `/__version__` returns
  static version metadata.

---

## 10. Explicitly added security mechanisms

These mechanisms are present in the implementation; items marked *(review)* were
added during the two review passes (commits `dfc5da0`, `92e80b5`; details in
`BUG_REPORT.md`).

**Login / identity**

* Mandatory PKCE S256 (43-char challenge check, verifier digest comparison).
* Single-use, transactional authorization codes; atomic code-consumed + token
  issuance *(review)*.
* Single-use refresh tokens with rotation and family/session revocation on reuse
  (post-v0.2.0); tokens are linked by `family_id` and retain a tombstone of the
  rotated hash for replay detection.
* Client-id binding for codes and refresh tokens; login validates `client_id`
  against the configured `fxa_client_id` and validates `redirect_uri` syntax
  *(review)*.
* `keys_jwk` validation/encryption happens before consuming the code; JWK JSON
  types are strictly checked so malformed keys return 400 not 500 *(review)*.
* Session expiry enforced at authentication, session-linked token/device
  revocation on destroy, schema migration for existing databases *(review)*.
* Canonical key-id derivation from `key_b` for scoped kid / CLI key_id /
  token-server `fxa_kid`, with a single `created_at` sample *(review)*.
* Scope enforcement: `fxa-credentials` requires the oldsync scope; the token
  server verifies the access token actually carries oldsync *(review)*.
* Device registration upsert guarded by owner uid (single statement + transaction)
  and rejection of non-string ids *(review)*.

**Throttling / replay**

* Per-IP login failure throttle with exponential cooldown, success reset, bounded
  table, and time-gated/full-cap-safe pruning *(review)*.
* HAWK nonce replay cache with bounded eviction instead of denial-of-service
  *(review)*.
* HAWK payload-hash verification for requests that include `hash=` *(review)*.
* HAWK timestamp leeway reduced to 60 s *(review)*.

**Crypto / encoding**

* Strict canonical base64 decoding (rejects non-zero trailing bits) *(review
  addition to existing codec)*.
* Constant-time comparisons for MAC/signature/hash checks.
* Strict JWE validation (IV/tag lengths, algorithm/encryption, AES-GCM buffer
  safety, empty plaintext handling) *(review)*.
* Type-checked tokenlib payload and JWK parsing *(review)*.
* Token hashes stored in DB (never plaintext access/refresh tokens).

**Transport / process / config**

* FastCGI socket temp-bind + restrictive umask + chmod + atomic rename *(review)*.
* Bounded request body/records/payload/total limits, including server-side batch
  totals independent of client headers *(review)*.
* Bounded connection queue and accept backoff *(review)*.
* Request body wiping after handling *(review)*.
* Daemon status pipe kept above stderr and `FD_CLOEXEC` *(review)*.
* `volatile std::sig_atomic_t` shutdown flag *(review)*.
* Absolute path validation for DB/socket, `CHANGE_ME` rejection, listen-fd ≥ 3,
  timeout bounds, token duration bounds *(review)*.
* Duplicate conflicting headers treated as absent; server name/scheme/URL
  validation; IPv6 Host parsing; case-insensitive `Accept`; HAWK quoted escapes
  *(review)*.
* FxA route method enforcement; the unused OpenID/OIDC discovery endpoint was
  removed (v0.2.0), leaving only the FxA-specific configuration document.
* Packaged config secret kept in `root:ffsyncd 0640`, systemd hardening flags,
  dedicated service user/group and `shadow`/`ffsyncd` supplemental groups
  *(review)*.

**Storage**

* All SQL bound parameters; transactions for writes; tombstones; TTL filtering;
  deterministic index pagination tie-breaker *(review)*.
* Batch append merge via `COALESCE`; batch deletion cleanup on collection/storage
  delete; collection auto-creation for batches; quota counters preserved while
  tracking disabled; fixed pagination parameter binding and unsigned range checks
  *(review)*.

---

## 11. Explicitly avoided / intentional non-goals

Consistent with the stated project limitations, the login flow and server are
deliberately minimal:

* **No 2FA/MFA, TOTP, WebAuthn, passkeys, OTP, or recovery codes.**
* **No remote authentication / federated identity** (no OIDC/SAML/SSO login,
  no external IdP, no LDAP/Active Directory integration beyond PAM host policy,
  no delegation or remote password checking). Login is local Linux PAM only.
* **No additional login options** beyond the username/password form (and the
  separate CLI JSON helper `POST /fxa/cli-login`); no "remember me"/2FA
  parameters.
* **No user self-registration / sign-up**; FxA accounts are created lazily on the
  first successful PAM login.
* **No password change, password reset, email verification, account deletion,
  account recovery, or password hashing/storage in the app** (PAM and the host
  own the Linux password; account keys are intentionally independent of it).
* **No pairing, no device commands or push subscriptions**, no WebPush/FCM/APNs
  integration; device listing/registration is metadata-only and `isCurrentDevice`
  is always false; no device destroy endpoint (devices are removed with their
  session on `/v1/session/destroy`).
* **No refresh-token reuse grace window** (rotation is strict: reuse of a
  rotated token immediately revokes the family and session); **no OAuth consent
  UI**, **no dynamic client registration**, **no confidential-client secrets**,
  **no authorization, introspection, JWKS, or OpenID discovery endpoints** (only
  the FxA-specific `/.well-known/fxa-client-configuration` document is
  advertised), and no full account-settings surface.
* **No TLS in `ffsyncd`** and **no TCP/network listener**; TLS termination and
  HTTPS enforcement are delegated to the reverse proxy. Plain HTTP is only for
  local testing (`identity.fxaccounts.allowHttp`).
* **No configuration via environment variables**; only the configuration file.
* **No cookies, no server-side browser sessions, no CSRF tokens** (no ambient
  cookie auth; credentials/tokens travel in bodies/headers), **no CSRF-prone
  state-changing GET endpoints**.
* **No encryption at rest** for SQLite; relies on filesystem permissions.
* **No account-level rate limit beyond failed-login throttling**, no general API
  request-rate limiter, no CAPTCHA; no automatic lockout beyond the per-IP
  throttle (PAM account policy may add more).
* **No audit log / structured security logging**; process uses service-manager
  logging and generic errors.
* **No security headers on the built-in HTML pages** (CSP, X-Frame-Options,
  etc.) — minimal static pages; operators can add them at the web server.
* **No Windows/macOS/Android/iOS-specific login flows**; Android/iOS untested.
* **No token revocation list for HAWK tickets**: tickets are stateless and valid
  until `expires` (`token_duration`, default 1 h); revoking a session/OAuth token
  does not revoke already-issued HAWK tickets before their expiry.
* **No password strength policy or breach checks** in `ffsyncd`; PAM policy
  governs.

---

## 12. Residual risks and operator guidance

* **HTTPS is mandatory but externally enforced.** If the socket/TLS boundary is
  misconfigured, Basic password verification and FxA login credentials are exposed
  in transit. Never expose the FastCGI socket to the network; keep `0660` and
  restricted directories.
* **`master_secret` compromise is total token compromise**: any party with it can
  mint HAWK tickets for arbitrary Linux uids (and derive request keys). Keep the
  config file readable only by the service group (packaged `root:ffsyncd 0640`),
  rotate on suspected compromise (invalidates all issued tickets).
* **`fxa.sqlite3`/`ffsync.sqlite3` contain sensitive material**: account key
  material (`key_a`/`key_b`/`scoped_key`), device metadata, and session
  id/key (which allow session/Hawk-session impersonation until session expiry),
  though access/refresh tokens are stored only as hashes. Protect database files
  and backups with filesystem permissions; only the service account needs access.
* **Shared Linux accounts share Sync data** because storage is keyed by uid; an
  account with multiple OS users cannot share one FxA identity, and multiple
  Linux users with the same uid share data by design.
* **PAM configuration** must include `pam_acct_mgmt`; the service user needs
  `shadow` read access (or root) for `pam_unix`. `pam_faillock`/account lockout is
  the host's responsibility; `ffsyncd` adds per-IP throttle only.
* **`REMOTE_ADDR` is trusted** from the FastCGI environment: if the reverse proxy
  forwards a client-controlled address or all clients appear as the proxy IP,
  throttle granularity is weakened (shared bucket). Configure the web server to
  supply the real client address (see `SERVER_CONFIG.md`).
* **Bearer tokens are replayable until expiry** (access 6 h, current refresh
  token up to 30 days, HAWK tickets `token_duration`): they are returned over TLS
  and must not be logged by proxies; TLS and host security protect them.
  Refresh tokens rotate on every use and reuse revokes the family/session.
  `/v1/destroy` and `/v1/oauth/destroy` are possession-based revocation (no
  client authentication).
* **`/fxa/cli-login` issues tokens with password only** (no PKCE) and is exposed
  on the same route as the web login; it is intended for CLI clients. If not
  needed, block it at the reverse proxy.
* **Account existence oracle**: `/v1/account/status` returns whether a uid exists
  (uid is SHA-256 of the username prefix, not secret). Intentional for FxA
  compatibility.
* **Refresh rotation is strict (no reuse grace window)**: a lost token-endpoint
  response, a crash before the client persists the new `refresh_token`, or two
  concurrent refreshes with the same token will be treated as reuse and revoke
  the family/session, requiring a fresh login. Clients must store the rotated
  `refresh_token` returned by `/v1/oauth/token`; a client that ignores it will
  fail its next refresh and be forced to sign in again.
* **No HAWK ticket revocation** after issuance; expiry (`token_duration`) is the
  bound. Keep `token_duration` reasonable (default 3600 s).
* **`enforce_quota`/`enable_quota` default off**; enable and set limits for
  multi-user or untrusted clients. Per-request and per-collection limits are always
  enforced; quota is optional.
* **Deployment sysctl/ulimits** should accommodate worker threads and file
  descriptors; accept backoff handles `EMFILE`, but resource exhaustion still
  degrades availability.
* **Built-in HTML pages lack CSP/frame headers and use inline scripts**; if the
  pages are exposed to hostile embedding, add appropriate proxy headers.
* **DB schema migrations** are additive (`ALTER TABLE ... ADD COLUMN`) at startup;
  keep backups and ensure the service account owns the databases.

---

## 13. Verification and tests

* Build: C++23, warnings enabled and `SYNC_WARNINGS_AS_ERRORS=ON` builds cleanly.
* Test suite: 15 CTest binaries (`test_codec`, `test_crypto`, `test_jwe`,
  `test_sync_timestamp`, `test_settings`, `test_http`, `test_fastcgi`,
  `test_auth`, `test_hawk`, `test_login_throttle`, `test_sqlite_storage_db`,
  `test_fxa`, `test_handlers`, `test_cli`, `test_server`), all passing.
* Security-relevant coverage includes: PKCE challenge validation, single-use
  codes, wrong client/verifier/redirect/client-id rejection, scoped-key JWE
  round-trip and tamper rejection, HAWK signature/expiry/replay/payload-hash
  verification, nonce-cache behavior, login throttling/cooldown/bounds, session
  expiry and revocation, refresh-token rotation and reuse detection, device
  ownership, token-server scope checks, key-id
  consistency, base64/hex strictness, JSON/type/range validation, batch limits
  and merge semantics, deletion/cleanup, FastCGI framing/limits, socket role and
  unknown-role handling, settings validation, and format/header parsing.
* `BUG_REPORT.md` documents the two review passes (F1–F38), the verified
  reproduction details, and the fixes/regression tests for each.

---

## 14. Summary of design boundaries

* **Identity**: local Linux PAM password verification; accounts auto-create;
  FxA uid = SHA-256(username) prefix.
* **Authentication**: PAM + per-IP exponential throttle; PKCE S256 OAuth code
  flow; scoped-key JWE to client JWK; SHA-256 hashed bearer tokens; stateless
  signed tokenlib/HAWK tickets with replay cache and payload hash; HTTP Basic/PAM
  for direct clients.
* **Authorization**: path/uid binding, HAWK tokens bound to numeric uid, account
  session ownership, device ownership, per-user SQL binding.
* **Crypto**: OpenSSL SHA-256/HMAC-SHA256/HKDF-SHA256, P-256 ECDH-ES + A256GCM
  JWE, strict encodings, constant-time comparisons, OpenSSL RNG.
* **Transport/process**: Unix FastCGI only, atomic socket creation with
  permissions, request/body/record limits, timeouts, bounded workers/queues,
  daemonization with status pipe, absolute paths, validated identity/URLs,
  fortified packaging permissions.
* **Explicitly absent**: 2FA/MFA, remote/federated auth, registration/password
  management/account deletion, pairing/push/device commands, consent/dynamic
  clients/JWKS/introspection/authorization endpoints, TLS, TCP listener,
  cookies, environment config, at-rest encryption, CSP headers, HAWK-ticket
  revocation, audit logging.

# ffsyncd

A C++23 Firefox Sync storage server with a small, self-hosted
Firefox Accounts-compatible identity provider. It runs as a **FastCGI
responder** behind nginx/Apache, stores Sync data in **SQLite**, and
authenticates users against **Linux accounts via PAM**.

Firefox signs in through the bundled FxA-compatible content page using the
Linux username and password, receives an OAuth token, exchanges it at the
built-in token server for HAWK credentials, and then syncs normally.

## Layout

```
CMakeLists.txt
ffsyncd.conf.example   sample daemon configuration
include/ffsync/   public headers
lib/                   implementation
apps/                  ffsyncd entry point
tests/                 one CTest binary per component
third_party/json/      nlohmann/json submodule
```

Components:

- `codec` — Base64 (standard and URL-safe) and hex.
- `crypto` — SHA-256, HMAC-SHA256, HKDF-SHA256, random bytes.
- `jwe` — ECDH-ES/A256GCM compact JWE used for FxA scoped keys.
- `sync_timestamp` — Sync millisecond timestamps, headers, pagination.
- `errors` — Weave error codes and HTTP status mapping.
- `http` — transport-neutral request/response types and URL helpers.
- `fastcgi` — FastCGI record codec and Unix-socket responder.
- `auth` — Basic parsing, PAM verification, Linux uid lookup.
- `hawk` — tokenlib tokens and HAWK request authentication.
- `fxa` — FxA-compatible config, OpenID discovery, content page, OAuth,
  profile, sessions, devices, token server.
- `sqlite_storage_db` — collections, BSOs, batches, quota.
- `handlers` — Sync 1.5 protocol endpoints (HAWK or Basic auth).
- `settings` / `server` — configuration and process wiring.
- `cli` / `daemon` — `-d`/`-c` option parsing and POSIX daemonization.

## Build and test

```bash
git submodule update --init --recursive
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Dependencies: C++23 compiler (GCC 14+ / Clang 18+), CMake 3.25+, SQLite3,
OpenSSL (crypto primitives only), PAM (`libpam-dev`), pthreads.

Test binaries:

```
test_codec  test_crypto  test_jwe  test_sync_timestamp  test_settings
test_http   test_fastcgi  test_auth  test_hawk  test_sqlite_storage_db
test_fxa    test_handlers
```

## Firefox configuration

Point Firefox at the public root URL:

```
identity.fxaccounts.autoconfig.uri = https://sync.example.com
```

Firefox fetches `/.well-known/fxa-client-configuration` from that root and
derives the auth, OAuth, profile and token-server URLs. For local HTTP testing,
also set:

```
identity.fxaccounts.allowHttp = true
```

Then use **Settings → Sync → Sign in**. Firefox opens the bundled content page,
which asks for the Linux username and password and sends the standard FxA
WebChannel messages (`fxaccounts:login`, `fxaccounts:oauth_login`).

The sign-in flow is:

1. Firefox starts OAuth with PKCE and a `keys_jwk`.
2. The content page POSTs the credentials and OAuth parameters to `/fxa/login`.
3. PAM verifies the password; the server creates an account, session and
   authorization code.
4. The page sends `fxaccounts:login` and `fxaccounts:oauth_login` over the
   WebChannel.
5. Firefox exchanges the code at `/v1/oauth/token`, receiving an access token,
   refresh token and `keys_jwe` containing the Sync scoped key.
6. Firefox calls `/1.0/sync/1.5` with the access token and receives a
   tokenlib/HAWK token.
7. Storage requests at `/1.5/{uid}/...` are authenticated with HAWK.

Custom clients may continue to use HTTP Basic/PAM directly against the storage
endpoints.

## Mozilla application-services client

`Testing/mozilla-sync-cli` is a command-line client built on Mozilla's
`fxa-client` and `sync15` crates. It runs the real OAuth/PKCE flow, decrypts
the scoped-keys JWE, registers a device, exchanges the access token for HAWK
credentials, and encrypts/decrypts records with `sync15::KeyBundle`.

```bash
./Testing/mozilla-sync-cli/install.sh
CLI="$PWD/Testing/as-target/debug/ffsyncd-cli"
$CLI http://127.0.0.1:8080 alice alicepass collections
$CLI http://127.0.0.1:8080 alice alicepass create passwords rec1 \
  '{"hostname":"example.com","username":"alice"}'
$CLI http://127.0.0.1:8080 alice alicepass list passwords
```

See `Testing/mozilla-sync-cli/README.md` for the VM build environment and
design notes.

## PAM setup

Create `/etc/pam.d/syncserver`:

```
@include common-auth
@include common-account
```

`pam_unix` reads `/etc/shadow`, so the FastCGI process must be able to read it
(run as root, or as a dedicated user in the `shadow` group). Expired or locked
accounts are rejected by `pam_acct_mgmt`.

## nginx example

The socket must be reachable only by the web server and the service. TLS is
terminated by nginx; Basic/FxA credentials must not be exposed over plain HTTP.

```nginx
server {
    listen 443 ssl;
    server_name sync.example.com;
    # TLS configuration omitted.

    location / {
        include fastcgi_params;
        fastcgi_param SCRIPT_NAME "";
        # Firefox sends the WebChannel messages and FxA requests here.
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
        fastcgi_pass unix:/run/ffsyncd.sock;
    }
}
```

Run:

```bash
SYNC_FASTCGI__SOCKET=/run/ffsyncd.sock \
SYNC_ffsync__DATABASE_URL=/var/lib/ffsyncd/sync.sqlite3 \
SYNC_FXA__DATABASE_URL=/var/lib/ffsyncd/fxa.sqlite3 \
SYNC_FXA__BASE_URL=https://sync.example.com \
SYNC_FXA__EMAIL_DOMAIN=example.com \
SYNC_MASTER_SECRET="$(head -c 32 /dev/urandom | base64)" \
SYNC_AUTH__PAM_SERVICE=syncserver \
./build/ffsyncd
```

Or run as a daemon using a configuration file:

```bash
sudo install -m 0600 ffsyncd.conf.example /etc/ffsyncd.conf
sudo ./build/ffsyncd -d
```

`-d` detaches from the terminal and reads `/etc/ffsyncd.conf` by default. Use
`-c FILE` to read a different file. The file uses simple `key = value` lines;
`master_secret` is required. Both friendly names (`fastcgi_socket`) and
environment-style names (`SYNC_FASTCGI__SOCKET`) are accepted. Environment
variables override values from the file.

The listening socket is created before the process detaches, so bind and
configuration errors are reported to the terminal. Standard input, output and
error are redirected to `/dev/null` after daemonizing; use the front-end web
server or a service manager for logging. The daemon keeps its working
directory, so use absolute paths for the socket and database files.

## Configuration

Every setting can be provided as a `SYNC_*` environment variable or as a
`key = value` line in `/etc/ffsyncd.conf` (or the file passed with `-c`).
Friendly config keys omit the `SYNC_` prefix and use lower case, for example
`master_secret`, `fastcgi_socket`, `ffsync_database_url` and
`fxa_base_url`. Environment variables take precedence over the file.

| Variable | Default | Purpose |
|---|---|---|
| `SYNC_FASTCGI__SOCKET` | `syncserver.sock` | Unix socket to create |
| `SYNC_FASTCGI__LISTEN_FD` | unset | Adopt an inherited listening descriptor |
| `SYNC_FASTCGI__SOCKET_MODE` | `0660` | Socket permissions (octal) |
| `SYNC_ffsync__DATABASE_URL` | `ffsync.sqlite3` | Sync data |
| `SYNC_FXA__DATABASE_URL` | `fxa.sqlite3` | Accounts, sessions, OAuth |
| `SYNC_FXA__BASE_URL` | `http://localhost:8000` | Public root URL |
| `SYNC_FXA__EMAIL_DOMAIN` | `example.com` | Suffix for FxA emails |
| `SYNC_FXA__CLIENT_ID` | Firefox desktop ID | Expected OAuth client |
| `SYNC_FXA__TOKEN_DURATION` | `3600` | HAWK token lifetime (seconds) |
| `SYNC_MASTER_SECRET` | required | tokenlib/HAWK signing secret |
| `SYNC_AUTH__PAM_SERVICE` | `syncserver` | PAM service name |
| `SYNC_WORKER_THREADS` | CPU count | FastCGI workers |
| `SYNC_ffsync__ENABLE_QUOTA` | `false` | Track per-user usage |
| `SYNC_ffsync__ENFORCE_QUOTA` | `false` | Reject writes over the limit |
| `SYNC_ffsync__LIMITS__*` | protocol defaults | Request limits |
| `SYNC_ffsync__REQUIRE_COLLECTION_DELETE_CONFIRMATION` | `false` | Require `X-Confirm-Delete: 1` |

## Storage protocol notes

- Storage paths are `/1.5/{uid-or-username}/...` for Basic clients. HAWK
  tokens are always bound to the numeric Linux uid.
- `GET /__heartbeat__`, `/__lbheartbeat__` and `/__version__` are unauthenticated.
- Errors use the legacy Weave numeric body (`0`, `14`, `17`, ...).
- `X-Last-Modified`, `X-Weave-Records`, `X-Weave-Next-Offset` and the
  `X-If-Modified-Since` / `X-If-Unmodified-Since` preconditions are implemented.
- Batch uploads (`?batch=...`, `?commit=true`) follow the reference semantics,
  including the batch-id encoding and two-hour lifetime.
- `GET /1.5/{user}/info/configuration` reports the configured limits.

## SQLite schemas

Sync data: `collections` (standard ids 1–13, custom from 101), `bso`,
`user_collections`, `batch_uploads`, `batch_upload_items`. Keyed by Linux uid.

FxA: `accounts` (FxA uid, username, email, Linux uid, scoped key),
`sessions`, `oauth_codes`, `oauth_tokens`, `devices`. WAL mode and a busy
timeout are enabled; schemas are created at startup.

## Security notes

- The FastCGI socket is the trust boundary: keep it mode `0660`, owned by the
  service group, and never expose it on a network socket.
- Run behind HTTPS. FxA credentials and WebChannel login must not traverse
  plain HTTP (except with `identity.fxaccounts.allowHttp=true` for local tests).
- Passwords are wiped from decoded buffers and credential objects; they are
  never logged.
- OAuth codes are single-use and expire after ten minutes; PKCE S256 is
  enforced. Access tokens are stored as SHA-256 hashes.
- Scoped keys are generated per account and delivered only as JWE encrypted to
  Firefox's ephemeral `keys_jwk`.
- `SYNC_MASTER_SECRET` must be stable: changing it invalidates all issued HAWK
  tokens (clients recover by requesting a new token).

## Current limitations

The FxA provider implements the minimum Firefox Desktop needs to sign in and
sync. It does not implement pairing, password change, account deletion,
email verification, device commands/push, or the full account settings
surface. Device listing/registration responses are compatible with
`fxa-client` but do not track commands or push subscriptions. Android and iOS
are untested. Refresh tokens are issued but not rotated.

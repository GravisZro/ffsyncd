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
CLIENT_CONFIG.md        client configuration guide
SERVER_CONFIG.md        web server configuration guide
ffsyncd.conf.example   sample daemon configuration
src/                   implementation, headers and entry point
src/main.cpp           ffsyncd entry point
tests/                 one CTest binary per component
json/                  nlohmann/json submodule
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

Dependencies: C++23 compiler (GCC 12+ verified; newer GCC/Clang
recommended), CMake 3.25+, SQLite3, OpenSSL (crypto primitives only), PAM
(`libpam-dev`), pthreads.

Test binaries:

```
test_codec  test_crypto  test_jwe  test_sync_timestamp  test_settings
test_http   test_fastcgi  test_auth  test_hawk  test_sqlite_storage_db
test_fxa    test_handlers  test_cli  test_login_throttle
```

## Debian package

Build an installable `.deb` with:

```bash
./scripts/build-deb.sh
# writes dist/ffsyncd_0.1.0_amd64.deb
```

The script builds from a temporary copy of the tree with
`dpkg-buildpackage -us -uc -b`; the packaging files are under `debian/`.
Build on the target Debian release because the binary links the host libc and
OpenSSL. Install it with:

```bash
sudo apt install ./dist/ffsyncd_0.1.0_amd64.deb
```

The package creates the `ffsyncd` system user, installs the systemd unit, and
runs `/usr/sbin/ffsyncd-configure` during configuration. That script writes
`/etc/ffsyncd.conf` with a freshly generated `master_secret`; an existing
configuration file is preserved. To regenerate it explicitly:

```bash
sudo ffsyncd-configure --force
```

For systems without systemd the package also installs a SysV init script at
`/etc/init.d/ffsyncd` with defaults in `/etc/default/ffsyncd`:

```bash
sudo service ffsyncd start
sudo service ffsyncd status
sudo service ffsyncd stop
```

The package build dependencies are `debhelper`, `cmake`, `ninja-build`,
`libsqlite3-dev`, `libpam0g-dev` and `libssl-dev`.

## Releases

Release packages are built locally; nothing is uploaded to GitHub. Build the
Debian package on the target Debian release with:

```bash
./scripts/build-deb.sh
# writes dist/ffsyncd_0.1.0_amd64.deb
```

Create a source archive from the same tree with:

```bash
version="$(sed -n '1s/^ffsyncd (\([^)]*\)).*/\1/p' debian/changelog)"
tar --transform "s,^,ffsyncd-${version}/," -czf "dist/ffsyncd-${version}.tar.gz" \
  .clang-format .clang-format-ignore .gitignore .gitmodules \
  CMakeLists.txt CLIENT_CONFIG.md LICENSE README.md SERVER_CONFIG.md \
  debian ffsyncd.conf.example json/single_include scripts src tests
```

## Firefox configuration

See [`CLIENT_CONFIG.md`](CLIENT_CONFIG.md) for Firefox Desktop and command-line
client setup.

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

## Mozilla application-services compatibility

The FxA and Sync storage endpoints are compatible with Mozilla's
`fxa-client` and `sync15` libraries. Client-side setup is documented in
[`CLIENT_CONFIG.md`](CLIENT_CONFIG.md).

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

See [`SERVER_CONFIG.md`](SERVER_CONFIG.md) for complete nginx and lighttpd
configurations, TLS notes, and troubleshooting.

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
        fastcgi_pass unix:/run/ffsyncd/ffsyncd.sock;
    }
}
```

Create the configuration file, then run in the foreground or as a daemon:

```bash
sudo install -m 0600 ffsyncd.conf.example /etc/ffsyncd.conf
sudoedit /etc/ffsyncd.conf          # set master_secret and site paths
sudo install -d -o www-data -g www-data /var/lib/ffsyncd /run/ffsyncd

sudo ./build/ffsyncd                # foreground
sudo ./build/ffsyncd -d             # daemon
```

`ffsyncd` always reads `/etc/ffsyncd.conf` unless `-c FILE` is given. `-d`
detaches from the terminal. The file uses simple `key = value` lines and
`master_secret` is required. Configuration values are never read from
environment variables.

The listening socket is created before the process detaches, so bind and
configuration errors are reported to the terminal. Standard input, output and
error are redirected to `/dev/null` after daemonizing; use the front-end web
server or a service manager for logging. The daemon keeps its working
directory, so use absolute paths for the socket and database files.

## Configuration

Settings come only from the configuration file. Each line is `key = value`;
blank lines and lines beginning with `#` or `;` are ignored. Values may be
quoted, and base64 secrets keep their `=` padding.

| Key | Default | Purpose |
|---|---|---|
| `master_secret` | required | tokenlib/HAWK signing secret |
| `fastcgi_socket` | `/run/ffsyncd/ffsyncd.sock` | Unix socket to create |
| `fastcgi_listen_fd` | unset | Adopt an inherited listening descriptor |
| `fastcgi_socket_mode` | `0660` | Socket permissions (octal) |
| `ffsync_database_url` | `/var/lib/ffsyncd/sync.sqlite3` | Sync SQLite database |
| `fxa_database_url` | `/var/lib/ffsyncd/fxa.sqlite3` | Accounts/OAuth SQLite database |
| `pam_service` | `syncserver` | PAM service name |
| `fxa_client_id` | Firefox desktop ID | Expected OAuth client |
| `fxa_metrics_hash_secret` | `master_secret` | Metrics hash secret |
| `token_duration` | `3600` | HAWK token lifetime (seconds) |
| `worker_threads` | CPU count | FastCGI workers |
| `enable_quota` | `false` | Track per-user usage |
| `enforce_quota` | `false` | Reject writes over the limit |
| `require_collection_delete_confirmation` | `false` | Require `X-Confirm-Delete: 1` |
| `max_post_bytes`, `max_post_records`, `max_record_payload_bytes`, `max_request_bytes`, `max_total_bytes`, `max_total_records`, `max_quota_limit` | protocol defaults | Request limits |

The public origin advertised in `/.well-known/fxa-client-configuration`,
OpenID discovery, and token-server responses is derived from each request. The
web server must set the FastCGI `SERVER_NAME` parameter to the public hostname
and pass the request scheme as `REQUEST_SCHEME` or `HTTPS`. `SERVER_PORT` is
used when the origin is not on the scheme's default port.

Use absolute paths for `ffsync_database_url` and `fxa_database_url`. The SQLite
parent directory must exist and be writable by the service user; with systemd,
`StateDirectory=ffsyncd` creates `/var/lib/ffsyncd`.

`/usr/sbin/ffsyncd-configure` generates a complete configuration file with a
random 32-byte base64 `master_secret`:

```bash
sudo ffsyncd-configure                 # create /etc/ffsyncd.conf
sudo ffsyncd-configure --force         # replace it with a new secret
sudo ffsyncd-configure -c /tmp/test.conf
```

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
- Failed password authentication is throttled per client IP. After three
  failures, the IP enters an exponential cooldown starting at 30 seconds and
  capped at one hour. A successful login clears the cooldown.
- OAuth codes are single-use and expire after ten minutes; PKCE S256 is
  enforced. Access tokens are stored as SHA-256 hashes.
- Scoped keys are generated per account and delivered only as JWE encrypted to
  Firefox's ephemeral `keys_jwk`.
- `master_secret` must be stable: changing it invalidates all issued HAWK
  tokens (clients recover by requesting a new token). Keep the configuration
  file mode `0600` (or `0640` with a restricted service group) because it
  contains the secret.

## Current limitations

The FxA provider implements the minimum Firefox Desktop needs to sign in and
sync. It does not implement pairing, password change, account deletion,
email verification, device commands/push, or the full account settings
surface. Device listing/registration responses are compatible with
`fxa-client` but do not track commands or push subscriptions. Android and iOS
are untested. Refresh tokens are issued but not rotated.

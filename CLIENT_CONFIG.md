# Client Configuration

This document covers connecting clients to `ffsyncd`. Server-side FastCGI and
web server setup is documented in [`SERVER_CONFIG.md`](SERVER_CONFIG.md).

## Contents

- [Common requirements](#common-requirements)
- [Firefox Desktop](#firefox-desktop)
- [Troubleshooting](#troubleshooting)

## Common requirements

- The client must use the same public origin configured in `fxa_base_url`.
  For example, if `/etc/ffsyncd.conf` contains:

  ```ini
  fxa_base_url = https://sync.example.com
  ```

  then Firefox and command-line clients must use
  `https://sync.example.com`.

- Use HTTPS for anything except local testing. The client must trust the TLS
  certificate.

- Mount the service at the root of the origin. The FxA content page, OAuth
  endpoints, token server, and Sync storage paths all share `/`.

- The server's web server must forward the `Host` and `Authorization` headers.
  See [`SERVER_CONFIG.md`](SERVER_CONFIG.md).

## Firefox Desktop

Point Firefox at the public root URL with the autoconfig preference:

```text
identity.fxaccounts.autoconfig.uri = https://sync.example.com
```

Firefox fetches `/.well-known/fxa-client-configuration` from that root and
derives the auth, OAuth, profile and token-server URLs.

For a local HTTP test only:

```text
identity.fxaccounts.autoconfig.uri = http://127.0.0.1:8080
identity.fxaccounts.allowHttp = true
```

Then use **Settings → Sync → Sign in**. Firefox opens the bundled content page,
which asks for the Linux username and password and sends the standard FxA
WebChannel messages (`fxaccounts:login`, `fxaccounts:oauth_login`).

If Firefox was previously signed in to another FxA server, disconnect it
first, then restart Firefox after changing the preference.

## Troubleshooting

- **Firefox cannot sign in**: `fxa_base_url` does not match the browser URL,
  the site is plain HTTP without `identity.fxaccounts.allowHttp`, or the TLS
  certificate is not trusted.
- **Firefox still contacts the old server**: disconnect the existing Sync
  account, verify `identity.fxaccounts.autoconfig.uri`, and restart Firefox.
- **CLI login returns 401**: verify the Linux username/password and that the
  server's PAM service (`pam_service`) is configured.
- **Login returns 429**: the client IP is in a cooldown after repeated failed
  logins. Wait for the `Retry-After` interval, or authenticate successfully
  from another IP.
- **CLI storage requests return 401**: check the client and server clocks, the
  HAWK token lifetime, and that the web server forwards `Host` and
  `Authorization`.
- **CLI cannot reach the server**: confirm the base URL includes the correct
  scheme, host, and port.

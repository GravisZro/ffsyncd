# Client Configuration

This document covers connecting clients to `ffsyncd`. Server-side FastCGI and
web server setup is documented in [`SERVER_CONFIG.md`](SERVER_CONFIG.md).

## Contents

- [Common requirements](#common-requirements)
- [Firefox Desktop](#firefox-desktop)
- [Troubleshooting](#troubleshooting)

## Common requirements

- Clients must use the public origin served by the web server. `ffsyncd`
  derives that origin from the FastCGI `SERVER_NAME`/`SERVER_PORT` parameters
  and the request scheme, so no base-URL setting is required.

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

- **Firefox cannot sign in**: the web server is not passing the public
  `SERVER_NAME` and request scheme, the site is plain HTTP without
  `identity.fxaccounts.allowHttp`, or the TLS certificate is not trusted.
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

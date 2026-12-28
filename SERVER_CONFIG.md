# Web Server Configuration

`ffsyncd` is a FastCGI responder. It does not listen on a TCP port itself; a
web server terminates TLS, accepts HTTP requests, and forwards them over the
Unix socket configured by `fastcgi_socket` (default
`/run/ffsyncd/ffsyncd.sock`).

Client-side setup is documented separately in
[`CLIENT_CONFIG.md`](CLIENT_CONFIG.md).

## Contents

- [Common requirements](#common-requirements)
- [Nginx](#nginx)
- [Lighttpd](#lighttpd)
- [Troubleshooting](#troubleshooting)

## Common requirements

1. Start `ffsyncd` and confirm the socket exists:

   ```bash
   systemctl status ffsyncd
   ls -l /run/ffsyncd/ffsyncd.sock
   ```

2. The web server user must be able to connect to the socket. The packaged
   service creates it as `ffsyncd:www-data` with mode `0660`:

   ```bash
   # Debian/Ubuntu web server accounts
   id www-data
   ```

   If you use a different web server account, set `fastcgi_socket_mode` and the
   service group accordingly, or add the account to the socket's group.

3. Forward the original `Host` and `Authorization` headers. The public origin
   in discovery and token-server responses is generated from `Host` and the
   request scheme, so no base-URL setting is required. HAWK request
   authentication and OAuth bearer tokens also depend on these headers. Do not
   enable authentication stripping or rewrite the `Authorization` header.

   When TLS terminates at a reverse proxy, forward the original host and
   scheme with `X-Forwarded-Host` and `X-Forwarded-Proto` (or the equivalent
   FastCGI variables). Otherwise `ffsyncd` advertises the internal origin.

4. Forward the client address in `REMOTE_ADDR`. Failed password logins are
   throttled per client IP. If ffsyncd is behind another proxy, configure that
   proxy to pass the real client address.

5. Mount the service at `/`. The FxA content page, OAuth endpoints, token
   server, and Sync storage paths all share the root URL.

6. Keep the web server's request-body limit at or above `ffsyncd`'s
   `max_request_bytes` (2.5 MiB by default). Increase it if you raise that
   setting.

7. Use HTTPS for anything except local testing. Client-side HTTP opt-ins are
   described in [`CLIENT_CONFIG.md`](CLIENT_CONFIG.md).

## Nginx

Install the FastCGI-capable nginx package and use a server block like this.
TLS settings are abbreviated.

```nginx
server {
    listen 443 ssl http2;
    server_name sync.example.com;

    ssl_certificate     /etc/letsencrypt/live/sync.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sync.example.com/privkey.pem;

    # Must be at least ffsyncd's max_request_bytes.
    client_max_body_size 4m;

    location / {
        include fastcgi_params;
        fastcgi_param SCRIPT_NAME "";
        fastcgi_param HTTP_HOST $http_host;
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
        fastcgi_param REMOTE_ADDR $remote_addr;
        fastcgi_pass unix:/run/ffsyncd/ffsyncd.sock;

        fastcgi_read_timeout 60s;
    }
}
```

For a local HTTP-only test:

```nginx
server {
    listen 127.0.0.1:8080;
    server_name localhost;

    location / {
        include fastcgi_params;
        fastcgi_param SCRIPT_NAME "";
        fastcgi_param HTTP_HOST $http_host;
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
        fastcgi_param REMOTE_ADDR $remote_addr;
        fastcgi_pass unix:/run/ffsyncd/ffsyncd.sock;
    }
}
```

Reload nginx after changing the configuration:

```bash
sudo nginx -t
sudo systemctl reload nginx
```

## Lighttpd

Enable `mod_fastcgi` and route every request to the ffsyncd socket.

```lighttpd
server.modules += ( "mod_fastcgi" )

server.document-root = "/var/www/html"
server.port = 8080
server.bind = "127.0.0.1"
server.username = "www-data"
server.groupname = "www-data"

server.pid-file = "/run/lighttpd/lighttpd.pid"
server.errorlog = "/var/log/lighttpd/error.log"
server.breakagelog = "/var/log/lighttpd/breakage.log"

fastcgi.server = (
    "/" => ((
        "socket" => "/run/ffsyncd/ffsyncd.sock",
        "check-local" => "disable",
        "broken-scriptfilename" => "enable"
    ))
)
```

The `check-local` option is required because there is no file on disk matching
the FxA and Sync URLs. `broken-scriptfilename` makes lighttpd pass the original
request path through to the responder.

For HTTPS, enable `mod_openssl` and replace the HTTP listener with the TLS
socket block:

```lighttpd
server.modules += ( "mod_fastcgi", "mod_openssl" )

$SERVER["socket"] == "0.0.0.0:443" {
    ssl.engine  = "enable"
    ssl.pemfile = "/etc/lighttpd/sync.example.com.pem"
    ssl.privkey = "/etc/lighttpd/sync.example.com.key"

    fastcgi.server = (
        "/" => ((
            "socket" => "/run/ffsyncd/ffsyncd.sock",
            "check-local" => "disable",
            "broken-scriptfilename" => "enable"
        ))
    )
}
```

Check and reload lighttpd:

```bash
sudo lighttpd -t -f /etc/lighttpd/lighttpd.conf
sudo systemctl reload lighttpd
```

If lighttpd rejects larger uploads, raise its request-body limit to at least
`ffsyncd`'s `max_request_bytes`.

## Troubleshooting

- **nginx returns 502/503**: the socket path is wrong, `ffsyncd` is not
  running, or the web server user cannot access the socket.
- **Storage returns 401**: the web server dropped the `Host` or
  `Authorization` header, or the HAWK token expired. Verify the forwarded
  headers and the system clock.
- **Clients cannot sign in**: the web server is not forwarding the public
  `Host` and scheme, or the TLS certificate is not trusted. See
  [`CLIENT_CONFIG.md`](CLIENT_CONFIG.md).
- **413 Request Entity Too Large**: raise the web server's body limit to at
  least `ffsyncd`'s `max_request_bytes`.
- **PAM authentication fails**: the service account must be able to read
  `/etc/shadow` (normally via the `shadow` group), and
  `/etc/pam.d/syncserver` must exist.
- **403 from lighttpd**: confirm `check-local = "disable"` and that the
  `fastcgi.server` block covers `/`.

# Web Server Configuration

`ffsyncd` is a FastCGI responder. It does not listen on a TCP port itself; a
web server terminates TLS, accepts HTTP requests, and forwards them over the
Unix socket configured by `fastcgi_socket` (default
`/run/ffsyncd/ffsyncd.sock`).

## Contents

- [Common requirements](#common-requirements)
- [Nginx](#nginx)
- [Lighttpd](#lighttpd)
- [Firefox client configuration](#firefox-client-configuration)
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

3. `fxa_base_url` in `/etc/ffsyncd.conf` must be the public origin users see,
   including scheme and port. It is embedded in OAuth and token-server
   responses. For a local HTTP test:

   ```ini
   fxa_base_url = http://127.0.0.1:8080
   ```

   For production:

   ```ini
   fxa_base_url = https://sync.example.com
   ```

4. Forward the original `Host` and `Authorization` headers. HAWK request
   authentication and OAuth bearer tokens depend on them. Do not enable
   authentication stripping or rewrite the `Authorization` header.

5. Mount the service at `/`. The FxA content page, OAuth endpoints, token
   server, and Sync storage paths all share the root URL.

6. Keep the web server's request-body limit at or above `ffsyncd`'s
   `max_request_bytes` (2.5 MiB by default). Increase it if you raise that
   setting.

7. Use HTTPS for anything except local testing. Firefox rejects plain HTTP
   unless `identity.fxaccounts.allowHttp` is explicitly enabled.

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
        fastcgi_param HTTP_HOST $host;
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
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
        fastcgi_param HTTP_HOST $host;
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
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

## Firefox client configuration

Point Firefox at the public origin:

```text
identity.fxaccounts.autoconfig.uri = https://sync.example.com
```

For a local HTTP test only:

```text
identity.fxaccounts.autoconfig.uri = http://127.0.0.1:8080
identity.fxaccounts.allowHttp = true
```

`fxa_base_url` in `/etc/ffsyncd.conf` must match this origin exactly.

## Troubleshooting

- **nginx returns 502/503**: the socket path is wrong, `ffsyncd` is not
  running, or the web server user cannot access the socket.
- **Storage returns 401**: the web server dropped the `Host` or
  `Authorization` header, or the HAWK token expired. Verify the forwarded
  headers and the system clock.
- **Firefox cannot sign in**: `fxa_base_url` does not match the browser URL,
  the site is plain HTTP without `identity.fxaccounts.allowHttp`, or the TLS
  certificate is not trusted.
- **413 Request Entity Too Large**: raise the web server's body limit to at
  least `ffsyncd`'s `max_request_bytes`.
- **PAM authentication fails**: the service account must be able to read
  `/etc/shadow` (normally via the `shadow` group), and
  `/etc/pam.d/syncserver` must exist.
- **403 from lighttpd**: confirm `check-local = "disable"` and that the
  `fastcgi.server` block covers `/`.

# Reverse proxy

Session cookies are `Secure`, so the browser must reach Expirivo over HTTPS. Terminate TLS at a proxy and forward to `127.0.0.1:8000`, then set:

```sh
EXPIRIVO_TRUST_PROXY=true
EXPIRIVO_BASE_URL=https://expirivo.example.com
```

`EXPIRIVO_TRUST_PROXY` makes Expirivo use the **rightmost** `X-Forwarded-For` entry (the one your proxy appended) for login rate limiting, and `X-Forwarded-Proto` to decide whether to send HSTS. Only enable it when the app is reachable exclusively through your proxy, otherwise clients can spoof these headers.

## Caddy

```
expirivo.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

Caddy obtains certificates automatically, uses TLS 1.3, and supports post-quantum key exchange in current releases.

## nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name expirivo.example.com;
    ssl_certificate     /etc/ssl/expirivo.crt;
    ssl_certificate_key /etc/ssl/expirivo.key;
    ssl_protocols TLSv1.3;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, do not append client-supplied values
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Do not add your own `Content-Security-Policy` or cache headers; Expirivo sets them.

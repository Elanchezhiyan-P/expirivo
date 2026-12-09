# Expirivo

Self-hosted expiry tracker for DevOps teams. Track TLS certificates, domains, API keys, client secrets, licences, subscriptions and support contracts, and get alerted before they expire.

- One static binary, one SQLite file, about 15 MB of memory at idle.
- Sources: web UI, YAML inventory, TLS probe, RDAP domain expiry, Microsoft Entra ID app secrets and certificates, and a JSON API.
- Server-rendered HTML with HTMX. No Node toolchain, no SPA, no CDN: everything is embedded and works offline.
- Stores **metadata only** (name, type, owner, tags, expiry date, notes, renewal link). Never secret values.

![Dashboard](docs/screenshots/dashboard.jpg)

| Items list | Item detail |
|---|---|
| ![Items](docs/screenshots/items.jpg) | ![Detail](docs/screenshots/item-detail.jpg) |

| Settings | Phone, dark theme |
|---|---|
| ![Settings](docs/screenshots/settings.jpg) | ![Mobile](docs/screenshots/mobile-dark.jpg) |

| TLS probes (read-only discovered items) | API tokens |
|---|---|
| ![TLS probes](docs/screenshots/tls-probes.jpg) | ![API tokens](docs/screenshots/api-tokens.jpg) |

## Status

Milestones 1 to 4 are implemented: the web UI and scheduler, `check` mode with a YAML inventory and TLS probe, OIDC login with RDAP domain expiry and a JSON API, and Microsoft Entra ID discovery. Entra ID and OIDC are tested against mocks, not live services. See [CHANGELOG.md](CHANGELOG.md).

## Five-minute quickstart

You need Go 1.27 or newer to build from source, or Docker to use the image.

```sh
# 1. Build
make build                       # produces bin/expirivo

# 2. Create a master key. Keep it somewhere safe, outside the database.
./bin/expirivo genkey > master.key
chmod 600 master.key

# 3. Run
export EXPIRIVO_MASTER_KEY_FILE=$PWD/master.key
./bin/expirivo serve
```

Open <http://localhost:8080>, create the administrator account, then:

1. **Settings > Add webhook** (Slack, Teams, any JSON endpoint) or **Add SMTP**, and press **Send test**.
2. **Add item** for each thing that expires.
3. Leave it running. The scheduler evaluates every 15 minutes and sends each alert once.

Session cookies are `Secure`, so browsers only keep them over HTTPS. `http://localhost` is treated as secure by modern browsers, which is why the steps above work. For any other host, put a TLS proxy in front ([docs/reverse-proxy.md](docs/reverse-proxy.md)) or set `EXPIRIVO_TLS_CERT` and `EXPIRIVO_TLS_KEY`.

### Docker

```sh
docker build -t expirivo .
docker run --rm expirivo genkey > master.key
docker compose up -d            # see docker-compose.yml
```

The image is based on distroless and runs as a non-root user (65532). Data lives in `/data`.

## Configuration

Environment variables, plus an optional YAML file (`--config` or `EXPIRIVO_CONFIG`, see [expirivo.example.yaml](expirivo.example.yaml)). Environment variables win.

| Variable | Default | Purpose |
|---|---|---|
| `EXPIRIVO_MASTER_KEY` / `EXPIRIVO_MASTER_KEY_FILE` | required | 32-byte base64 key that encrypts saved secrets. `serve` refuses to start without it. |
| `EXPIRIVO_ADDR` | `:8080` | Listen address |
| `EXPIRIVO_DB` | `expirivo.db` | SQLite file |
| `EXPIRIVO_TZ` | `UTC` | Time zone that defines "today" |
| `EXPIRIVO_SCHEDULER_INTERVAL` | `15m` | How often items are evaluated (minimum `1m`) |
| `EXPIRIVO_BASE_URL` | empty | Public URL, used for links inside alerts |
| `EXPIRIVO_TRUST_PROXY` | `false` | Trust `X-Forwarded-For` and `X-Forwarded-Proto` from your reverse proxy |
| `EXPIRIVO_ALLOW_PRIVATE_TARGETS` | `false` | Let webhooks reach private, loopback and link-local addresses (see SSRF) |
| `EXPIRIVO_TLS_CERT`, `EXPIRIVO_TLS_KEY` | empty | Terminate TLS 1.3 in-process |
| `EXPIRIVO_LOG_LEVEL`, `EXPIRIVO_LOG_FORMAT` | `info`, `text` | `json` is available for log shippers |
| `EXPIRIVO_INVENTORY` | empty | Path of a YAML inventory file ([docs/sources.md](docs/sources.md)) |
| `EXPIRIVO_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_NAME`, `_AUTO_CREATE` | empty | OpenID Connect login ([docs/oidc.md](docs/oidc.md)); needs `EXPIRIVO_BASE_URL` |
| `EXPIRIVO_ENTRA_TENANT_ID`, `_CLIENT_ID`, `_CLIENT_SECRET` | empty | Entra ID app secret and certificate discovery ([docs/sources.md](docs/sources.md)) |

Commands: `serve`, `check`, `genkey`, `rotate-key`, `healthcheck`, `version`. Health endpoint: `GET /healthz`.

### Check mode for cron and CI

`expirivo check` loads the same configuration, refreshes every source, evaluates all items once, sends due alerts, prints a one-line summary and exits:

| Exit code | Meaning |
|---|---|
| 0 | Nothing needs attention |
| 1 | At least one item is expired or due within 7 days |
| 2 | Operational problem: configuration error, failed delivery, or a source that could not refresh |

It uses the same database and the same "fire once" records as `serve`, so running both never double-sends.

### Integrations

- [Item sources](docs/sources.md): YAML inventory, TLS probe, RDAP domains, Entra ID.
- [JSON API](docs/api.md) with bearer tokens, for dashboards and automation.
- [Single sign-on](docs/oidc.md).


## How alerts work

- Default thresholds are 30, 14, 7 and 1 days before expiry, editable in Settings and overridable per item.
- Each alert fires **once** per item, threshold, expiry date and channel. It survives restarts (it is recorded in the database) and resets when the expiry date changes.
- An item that has already expired gets one expired alert.
- If several thresholds were already crossed (an item created with five days left), only the tightest one is sent, so you are not flooded with catch-up messages.
- A failed delivery is retried on the next evaluation until it succeeds.
- An item that expires today still counts as active (0 days left).

## Security

Passwords use Argon2id, saved secrets use AES-256-GCM, sessions and CSRF are on by default, and the CSP forbids inline scripts. Read [docs/security.md](docs/security.md) for the model, SSRF risks, file permissions and key rotation, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## Development

```sh
make fmt vet lint test    # everything CI runs, except -race
make race                 # needs cgo (Linux or macOS, or Windows with gcc)
make cross                # cross-compile all six targets into dist/
```

Architecture decisions are in [docs/adr](docs/adr). Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE). The vendored HTMX (`internal/web/static/htmx.min.js`) is 0BSD; its licence is next to it.

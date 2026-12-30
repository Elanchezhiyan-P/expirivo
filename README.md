# Expirivo

Self-hosted expiry tracker for DevOps teams. Track TLS certificates, domains, API keys, client secrets, SSH keys, licences, subscriptions and support contracts, and get alerted before they expire.

- Python (FastAPI) with PostgreSQL. Server-rendered HTML with HTMX, no Node toolchain, no SPA, no CDN: every asset is vendored and works offline.
- Sources: web UI, YAML inventory, TLS probe, RDAP domain expiry, Microsoft Entra ID app secrets and certificates, and a JSON API.
- Stores **metadata only** (name, type, owner, tags, expiry date, notes, renewal link, renewal cost). Never secret values.
- Alerts reach the right person: Slack and Teams cards with Open and Renew buttons, email with Cc and Bcc, and direct email to an item's owner.
- One clean look, light or dark, for desktop, tablet and phone.

![Dashboard](docs/screenshots/dashboard.jpg)

| Items list | Item detail |
|---|---|
| ![Items](docs/screenshots/items.jpg) | ![Detail](docs/screenshots/item-detail.jpg) |

| Settings | Phone, dark theme |
|---|---|
| ![Settings](docs/screenshots/settings.jpg) | ![Mobile](docs/screenshots/mobile-dark.jpg) |

| Create and edit in a dialog | API tokens |
|---|---|
| ![Edit dialog](docs/screenshots/item-dialog.jpg) | ![API tokens](docs/screenshots/api-tokens.jpg) |

## Status

Milestones 1 to 4 are implemented (rewritten from Go to Python with PostgreSQL in 0.5.0): the web UI and scheduler, `check` mode with a YAML inventory and TLS probe, OIDC login with RDAP domain expiry and a JSON API, and Microsoft Entra ID discovery. Since then: accounts with two-factor sign-in, search and bulk actions, archive, owners as people, renewal cost, alert history, a read-only role and a redesigned UI. Entra ID and OIDC are tested against mocks, not live services. See [CHANGELOG.md](CHANGELOG.md).

## Quickstart (local)

You need Python 3.11 or newer and a PostgreSQL database.

```powershell
# 1. Install (Windows PowerShell; on Linux/macOS use: source .venv/bin/activate)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# 2. Create two databases once: expirivo (the app) and expirivo_test (tests only)
#    pgAdmin: right-click Databases > Create > Database, or:
#    psql -U postgres -c "CREATE DATABASE expirivo" -c "CREATE DATABASE expirivo_test"

# 3. Copy .env.example to .env and put your database password in it
copy .env.example .env

# 4. Run (tables are created automatically on first start)
python -m expirivo serve
```

Open <http://localhost:8000> and create the administrator account. On a first run with no master key configured, setup also generates one, saves it to `master.key` (or the path in `EXPIRIVO_MASTER_KEY_FILE`) and shows it once so you can copy it into a password manager. To bring your own key instead, run `python -m expirivo genkey > master.key` before starting. Then:

1. **Settings > Add webhook** (Slack, Teams, any JSON endpoint) or **Add SMTP**, and press **Send test**.
2. **Add item** for each thing that expires.
3. Leave it running. The scheduler evaluates every 15 minutes and sends each alert once.

`.env` is read from the working directory and never overrides variables that are already set. The database URL format is `postgresql://USER:PASSWORD@HOST:PORT/DATABASE`; percent-encode special characters in the password. If you have several PostgreSQL servers, use the port of the one you created the databases in.

Session cookies are `Secure`, so browsers only keep them over HTTPS. `http://localhost` is treated as secure by modern browsers, which is why the steps above work. For any other host, put a TLS proxy in front ([docs/reverse-proxy.md](docs/reverse-proxy.md)) or set `EXPIRIVO_TLS_CERT` and `EXPIRIVO_TLS_KEY`.

### Docker

```sh
docker compose run --rm expirivo genkey > master.key   # Docker secrets are read-only, so create the key up front
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" > .env
docker compose up -d            # Expirivo plus PostgreSQL, see docker-compose.yml
```

Compose pulls the published image `ghcr.io/elanchezhiyan-p/expirivo` (`linux/amd64` and `linux/arm64`). To upgrade, back up ([docs/backup.md](docs/backup.md)), then run `docker compose pull` and `docker compose up -d`. To build from source instead, replace `image:` with `build: .` in `docker-compose.yml`.

The image runs as a non-root user (65532) with a read-only root filesystem. All state lives in PostgreSQL.

### Shared hosting (cPanel / Passenger)

`expirivo/wsgi.py` exposes a WSGI `application` (through `a2wsgi`) for Passenger. The scheduler runs inside the process, so choose a setup that keeps one process alive, or run `python -m expirivo check` from cron instead.

## Configuration

Environment variables, plus an optional YAML file (`--config` or `EXPIRIVO_CONFIG`, see [expirivo.example.yaml](expirivo.example.yaml)). Environment variables win.

| Variable | Default | Purpose |
|---|---|---|
| `EXPIRIVO_MASTER_KEY` / `EXPIRIVO_MASTER_KEY_FILE` | `master.key` file | 32-byte base64 key that encrypts saved secrets. If none exists on a first run, the setup page creates the file and shows the key once. Once users exist, `serve` refuses to start without it. |
| `EXPIRIVO_DATABASE_URL` | required | PostgreSQL URL, for example `postgresql://user:pass@localhost:5432/expirivo` |
| `EXPIRIVO_HOST`, `EXPIRIVO_PORT` | `127.0.0.1`, `8000` | Listen address (use `0.0.0.0` in a container) |
| `EXPIRIVO_TZ` | `UTC` | Time zone that defines "today" |
| `EXPIRIVO_SCHEDULER_INTERVAL` | `15m` | How often items are evaluated (minimum `1m`) |
| `EXPIRIVO_BASE_URL` | empty | Public URL, used for links inside alerts |
| `EXPIRIVO_TRUST_PROXY` | `false` | Trust `X-Forwarded-For` and `X-Forwarded-Proto` from your reverse proxy |
| `EXPIRIVO_DEMO` | `false` | Show "View the demo as a guest" on the sign-in page: read-only, with sample items. Works only while the database has no items of your own |
| `EXPIRIVO_ALLOW_PRIVATE_TARGETS` | `false` | Let webhooks reach private, loopback and link-local addresses (see SSRF) |
| `EXPIRIVO_TLS_CERT`, `EXPIRIVO_TLS_KEY` | empty | Terminate TLS 1.3 in-process |
| `EXPIRIVO_LOG_LEVEL`, `EXPIRIVO_LOG_FORMAT` | `info`, `text` | `json` is available for log shippers |
| `EXPIRIVO_INVENTORY` | empty | Path of a YAML inventory file ([docs/sources.md](docs/sources.md)) |
| `EXPIRIVO_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_NAME`, `_AUTO_CREATE` | empty | OpenID Connect login ([docs/oidc.md](docs/oidc.md)); needs `EXPIRIVO_BASE_URL` |
| `EXPIRIVO_ENTRA_TENANT_ID`, `_CLIENT_ID`, `_CLIENT_SECRET` | empty | Entra ID app secret and certificate discovery ([docs/sources.md](docs/sources.md)) |

Commands (`python -m expirivo <command>` or the `expirivo` script): `serve`, `check`, `genkey`, `rotate-key`, `create-org`, `healthcheck`, `version`. Health endpoint: `GET /healthz`.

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
- Calendar feed (Settings > Calendar) for Outlook, Google or Apple Calendar, and a weekly digest message.
- CSV import and export of items.
- Two-factor sign-in with an authenticator app (Account page).
- Alert history (Settings > Alert history): every alert sent or failed, with the recipient and the error.
- Slack and Teams webhooks get rich cards; other webhooks get plain JSON. See [docs/api.md](docs/api.md) for the payload.
- Roles: Administrator, User and read-only Viewer (see [docs/security.md](docs/security.md)).
- [Backup, restore and upgrades](docs/backup.md).


## Using the app

- **Home:** what needs attention, soonest first, with counts, an environment filter and renewal spend per currency for items that have a cost.
- **Sources:** TLS and domain checks, Microsoft Entra ID, the JSON API, YAML inventory and CSV import in one place (admins).
- **Items:** filter, sort and save filters; bulk snooze, set owner or archive; **My items** shows what you own (by username or email); **Archive** holds items that no longer alert, until you restore or permanently delete them (admins). Duplicate, renew (with history) and snooze from an item.
- **Owners as people:** give an item an owner email (filled in automatically when the owner is a user with an email) and Expirivo also emails the owner directly through your first email channel. Turn this off in Settings > Alerts.
- **Search and jump:** press `Ctrl K` (`Cmd K` on Mac) to find items and open any page.
- **Keyboard:** `n` new item, `/` search, `g` then `d` home, `g` then `i` items.
- **Organisations:** one installation can keep several apart. `python -m expirivo create-org "Name" --admin USERNAME` adds one; see [docs/security.md](docs/security.md#organisations).
- **Settings:** click your name at the bottom of the side bar. Appearance follows your device unless you choose light or dark.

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

```powershell
ruff check .                  # lint
python -m pytest              # tests
```

Tests run on PostgreSQL when `EXPIRIVO_TEST_DATABASE_URL` is set (each test uses its own throwaway schema, so use a dedicated database) and fall back to a temporary SQLite file otherwise.

Architecture decisions are in [docs/adr](docs/adr). Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Branching, commit messages, what never to commit and how to release are in [docs/git.md](docs/git.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE). The vendored HTMX (`expirivo/static/htmx.min.js`) is 0BSD; its licence is next to it.

# Security model

## What is stored

Metadata only: name, type, owner, tags, expiry date, source, notes, renewal link. Expirivo has no field for secret values and the UI tells users not to paste them into notes.

Usernames and emails are stored in plaintext because they are used for lookup. Protect the PostgreSQL data directory with host-level disk encryption, give Expirivo a dedicated database role with no superuser rights, and require TLS for connections that leave the host (`?sslmode=require` in the URL).

Backups: use `pg_dump` for a consistent snapshot. Back up the master key separately from the database; the two together unlock saved secrets.

## Organisations

Every item, channel, target, token, setting and audit entry belongs to one organisation. The application filters each query to the signed-in organisation, and PostgreSQL row level security enforces the same rule in the database.

Row level security does not bind a superuser or a role with `BYPASSRLS`, and the Docker Compose example connects as one. When you host more than one organisation, create an ordinary role that owns the database and connect as that:

```sql
CREATE ROLE expirivo_app LOGIN PASSWORD 'a long random password' NOSUPERUSER NOBYPASSRLS;
CREATE DATABASE expirivo OWNER expirivo_app;
```

Expirivo logs a warning at startup when its role bypasses row level security. See [adr/0011-organisations.md](adr/0011-organisations.md).

## Passwords

Argon2id with a unique random 16-byte salt per user, `m=47104 KiB, t=2, p=1` (above the OWASP baseline of 19 MiB, t=2, p=1), stored in the standard `$argon2id$v=19$m=...,t=...,p=...$salt$hash` format. Hashes are upgraded automatically at the next successful login when the parameters change. At most two hashes run at once, which bounds peak memory to about 92 MiB during login bursts. Passwords are 12 to 128 characters.

Login is rate limited: five failures per 15 minutes per client address and per username. Unknown users cost the same CPU time as known ones, and the error message is identical.

## Sessions and CSRF

Session tokens are 32 random bytes; only their SHA-256 hash is stored. The cookie is `__Host-` prefixed, `HttpOnly`, `Secure`, `SameSite=Lax`. Sessions last 24 hours and are removed on logout, password reset or account disabling.

Every state-changing request (including HTMX requests) must carry a CSRF token that equals the CSRF cookie, either as the `csrf_token` form field or the `X-CSRF-Token` header (set globally by HTMX from the page). Requests with `Sec-Fetch-Site: cross-site` or a foreign `Origin` are rejected even with a valid token.

The Content Security Policy is `default-src 'none'; script-src 'self'; style-src 'self'; ...`. There are no inline scripts or styles, and HTMX is configured with `allowEval: false`. All template output is escaped by Jinja2.

## Secrets saved in the UI

SMTP passwords and webhook URLs are encrypted with AES-256-GCM using a random nonce per value, under a 32-byte master key from `EXPIRIVO_MASTER_KEY` or `EXPIRIVO_MASTER_KEY_FILE`. The key never touches the database. On a first run with no key configured, the setup page generates one, writes it exclusively to the key file (default `master.key`, owner-only permissions) and shows it once for you to back up. Once users exist, `serve` refuses to start without the key. Saved secrets are never rendered back into forms.

Note that a webhook URL is the credential for Slack and Teams, which is why it is encrypted.

### Key rotation

1. Generate a new key: `expirivo genkey > new.key`.
2. Stop `serve` (or accept a short window where channels cannot be decrypted).
3. Run:
   ```sh
   EXPIRIVO_MASTER_KEY_OLD=<old key> EXPIRIVO_MASTER_KEY_FILE=new.key expirivo rotate-key
   ```
   All values are decrypted with the old key first, so a wrong old key changes nothing.
4. Start `serve` with `EXPIRIVO_MASTER_KEY_FILE=new.key` and destroy the old key.

If the key is lost, saved channels cannot be recovered: re-enter their secrets in Settings.

## SSRF

Webhook channels make HTTP requests to a URL chosen by an administrator. That is a server-side request forgery surface. Mitigations:

- Only administrators can create or edit channels and trigger test sends.
- By default the HTTP client refuses to connect to loopback, private (RFC 1918 and unique-local), link-local (including cloud metadata at 169.254.169.254), multicast and unspecified addresses. The check runs on the resolved IP at connect time, so DNS rebinding and redirects cannot bypass it. At most three redirects are followed.
- Set `EXPIRIVO_ALLOW_PRIVATE_TARGETS=true` only if you deliberately post to internal services, and then restrict egress at the network level.
- Error messages never include the webhook URL.

The TLS probe also makes outbound connections to hosts that administrators enter. It is admin-only and uses the same address guard (`expirivo/netguard.py`), including for IP literals and DNS names that resolve to private addresses. RDAP lookups only reach servers named by the IANA bootstrap file and use the guard as well. Microsoft Graph and login endpoints are fixed hosts. The OIDC issuer is operator configuration, not user input.

The TLS probe deliberately does not verify the certificate chain (it reads the expiry date of whatever is presented), so a probe result says nothing about trust.

## API tokens

Tokens are `exp_` plus 32 random bytes, stored as SHA-256 hashes, shown once, scoped `read` or `write`, and revocable. Write tokens can only manage items created through the API. Failed attempts are rate limited per address. The API ignores cookies, so browser sessions cannot be used against it and CSRF does not apply. See [api.md](api.md).

## Single sign-on

PKCE, state bound to the browser by a cookie, nonce, and signature, audience and expiry checks. The client secret is environment only. Accounts are linked by a verified email only when it matches exactly one local user. See [oidc.md](oidc.md).

SMTP targets are chosen by administrators as well. Prefer network egress rules that only allow your mail relay.

## Transport

When `EXPIRIVO_TLS_CERT` and `EXPIRIVO_TLS_KEY` are set, the server uses TLS 1.3 only. Key exchange groups are whatever the linked OpenSSL offers, so hybrid post-quantum groups are available when OpenSSL supports them. For a reverse proxy see [reverse-proxy.md](reverse-proxy.md).

## Container

The image is based on `python:3.12-slim`, runs as UID 65532, and works with a read-only root filesystem (all state is in PostgreSQL).

## Roles

- **Administrator**: everything, including Settings, users, channels and permanent deletion.
- **User**: adds, edits, renews, snoozes, imports and archives items.
- **Viewer**: reads the dashboard, items and exports only. Every write route refuses a viewer with HTTP 403, not only the buttons being hidden.

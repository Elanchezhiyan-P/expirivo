# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added (Milestone 4)

- Microsoft Entra ID discovery: client secrets and certificates of app registrations, through Microsoft Graph (`Application.Read.All`).

### Added (Milestone 3)

- OpenID Connect login (authorization code with PKCE, state, nonce), with link-by-verified-email and optional auto-create.
- RDAP domain expiry source, managed in Settings > Domains.
- JSON API under `/api/v1` with scoped bearer tokens managed in Settings > API tokens. Write tokens manage only API-created items.

### Added (Milestone 2)

- `check` command with meaningful exit codes (0, 1, 2).
- YAML inventory file whose items are read-only in the UI.
- `Source` interface and a TLS probe source managed in Settings > TLS probes.
- Shared `netguard` SSRF guard for webhooks, probes and RDAP.

### Added (Milestone 1)

- `serve` mode: web UI with an in-process scheduler.
- First-run setup, local accounts (admin and user roles), Argon2id password hashing.
- Dashboard, items list with HTMX search, filters, sorting and pagination, item form with inline validation, item detail with alert history, delete confirmation.
- Create, edit and delete open in a dialog (native `<dialog>` loaded by HTMX) with validation errors shown inside it; every URL still works as a full page without JavaScript.
- UI redesign: sidebar navigation, a runway bar showing time left with the 30, 14 and 7 day alert marks, stacked cards on phones.
- Settings: default thresholds, notification channels with a send-test button, user management.
- SMTP and generic JSON webhook notifiers (Slack and Teams compatible).
- Threshold engine (30, 14, 7, 1 days plus one expired alert), fire-once alert records that survive restarts.
- AES-256-GCM encryption of saved secrets, `genkey` and `rotate-key` commands.
- CSRF protection, security headers with a strict CSP, login rate limiting, SSRF guard for webhooks.
- Embedded migrations, WAL mode, `/healthz`, graceful shutdown, structured logs.
- Makefile, Dockerfile, docker-compose example, GoReleaser config, GitHub Actions CI.

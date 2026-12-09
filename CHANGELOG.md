# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added (Milestone 1)

- `serve` mode: web UI with an in-process scheduler.
- First-run setup, local accounts (admin and user roles), Argon2id password hashing.
- Dashboard, items list with HTMX search, filters, sorting and pagination, item form with inline validation, item detail with alert history, delete confirmation.
- Settings: default thresholds, notification channels with a send-test button, user management.
- SMTP and generic JSON webhook notifiers (Slack and Teams compatible).
- Threshold engine (30, 14, 7, 1 days plus one expired alert), fire-once alert records that survive restarts.
- AES-256-GCM encryption of saved secrets, `genkey` and `rotate-key` commands.
- CSRF protection, security headers with a strict CSP, login rate limiting, SSRF guard for webhooks.
- Embedded migrations, WAL mode, `/healthz`, graceful shutdown, structured logs.
- Makefile, Dockerfile, docker-compose example, GoReleaser config, GitHub Actions CI.

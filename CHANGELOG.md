# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Renew button on items (keeps a renewal history), snooze for alerts, and an audit log of who changed what.
- Two-factor sign-in (TOTP authenticator app, QR code, single-use recovery codes); admins can reset a user's two-factor.
- Account page lists signed-in devices and can sign out the others.
- CSV import (all-or-nothing, duplicates skipped) and CSV export that follows the current filters.
- Private calendar feed (iCalendar) of every expiry date, and a weekly digest message.
- Notification channels can be limited to certain item owners.
- Saved filters, sortable columns, quick date buttons and tag suggestions in the item dialog, a shorter dialog with a "More options" section, and keyboard shortcuts (n, /, g d, g i).
- Health page (scheduler, channel deliveries, failed alerts, probe errors) and docs/backup.md.
- Account page: users can edit their email and change their own password (other sessions are signed out; email is read-only when single sign-on is enabled).
- Optional Cc and Bcc addresses on SMTP notification channels. Bcc addresses are sent in the envelope only.
- Responsive redesign: icon rail on tablets, top bar plus bottom tab bar on phones, bottom-sheet dialogs, stacked cards for every table.
- New look: a calm "Vault" skin by default and a colourful "Sunrise" skin (Account > Appearance), vendored Plus Jakarta Sans, greeting card and charts on the dashboard, date stamps and Renew and Edit buttons on every item row, a resizable sidebar and an account menu.
- Command palette (Ctrl K) to search items and jump to any page, bulk actions on the item list (snooze, set owner, delete), and toast messages with a progress bar.
- Redesigned Settings pages (cards, split layouts, channel list), a visual type picker in the item dialog, and timelines on the item detail page.
- Owners as people: an optional owner email on each item (filled in from the matching user), a "My items" view, and alerts emailed straight to the owner through the first email channel (switch in Settings > Notifications).
- Alert history page (Settings > Alert history) listing every alert that was sent or failed, with the recipient and the error.
- Slack and Teams webhooks now receive rich cards with the item details and Open and Renew buttons; other webhooks keep the plain JSON payload.
- Renewal cost and currency on each item, with 90 day and 12 month spend per currency on the dashboard; cost columns in CSV import and export.
- Archive instead of delete: archived items stop alerting and leave every list, and can be restored; permanent deletion only happens from the archive. Duplicate an item from its page.
- A read-only Viewer role that can look at items but not add, edit, archive or delete them.
- A redesigned sign-in page, docs/git.md (Git workflow) and an updated README.
- Board view (urgency lanes with countdown rings) and a month calendar page; bulk and owner features share one date model.
- Four home screens (Cards, Briefing, Heatmap, Radar), chosen on the home page or under Account > Appearance.
- Type-specific fields on items (for example registrar for domains, vendor and billing cycle for subscriptions), stored in a new `attrs` column (migration 0004) and shown on the item page.
- Alerts reach whoever an item is assigned to: an owner name is matched to a user (username, email, or `first last` for `first.last@`), so owners saved without an email still get emailed.
- Redesigned Users screen (people cards, role tiles, no page scroll) and a more compact, aligned layout across pages.

### Changed

- Rewrote the application in Python (FastAPI, SQLAlchemy, Alembic) with PostgreSQL as the database, replacing the Go and SQLite implementation. Features, UI, security model and alert semantics are unchanged.
- Configuration now uses `EXPIRIVO_DATABASE_URL`, `EXPIRIVO_HOST` and `EXPIRIVO_PORT` instead of `EXPIRIVO_DB` and `EXPIRIVO_ADDR`; a `.env` file is read from the working directory.
- JOSE and OIDC ID-token verification uses `joserfc`; Argon2id uses `argon2-cffi`; encryption uses `cryptography` (AES-256-GCM, same `v1:` format).
- Added a Dockerfile and a compose file that runs Expirivo with PostgreSQL, and a WSGI entry point for Passenger/cPanel hosting.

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
- Migrations at startup, `/healthz`, graceful shutdown, structured logs.
- Dockerfile, docker-compose example, GitHub Actions CI.

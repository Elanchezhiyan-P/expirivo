# 1. Stack: Python, FastAPI, PostgreSQL, Jinja2, HTMX 2

Status: accepted (supersedes the original Go and SQLite decision, replaced in 0.5.0)

## Context

Expirivo started as a Go binary with SQLite. The project moved to Python with PostgreSQL to fit the team's skills and hosting, including shared hosts that run Python through Passenger. Behaviour, UI, security model and alert semantics were kept.

## Decision

- FastAPI on uvicorn, with Jinja2 templates (autoescape on) and a strict CSP. The browser UI is server rendered; HTMX **2.0.11** is vendored (2.x is the long-term-stable line; moving to 4 should be its own ADR).
- PostgreSQL through SQLAlchemy 2 (synchronous sessions) and `psycopg` 3. Synchronous access keeps the code simple and the workload is small; route handlers that touch the database are plain `def` functions that FastAPI runs in a thread pool.
- Alembic migrations run programmatically at startup. A test fails if the migration and the models drift apart.
- Tests run on PostgreSQL when `EXPIRIVO_TEST_DATABASE_URL` is set, each test in its own schema, and fall back to a temporary SQLite file otherwise, so contributors without PostgreSQL can still run the suite.
- `PyYAML` for the config file and the YAML inventory (`safe_load` only).
- `a2wsgi` exposes the app as WSGI for Passenger/cPanel.

## Dependencies

| Package | Why |
|---|---|
| `fastapi`, `uvicorn`, `jinja2`, `python-multipart` | Web framework, server, templates, form parsing |
| `sqlalchemy`, `alembic`, `psycopg[binary]` | Database access and migrations |
| `argon2-cffi` | Argon2id password hashing |
| `cryptography` | AES-256-GCM for saved secrets |
| `joserfc` | OIDC ID-token verification; see ADR 7 |
| `httpx` | Outbound HTTP for webhooks, RDAP, OIDC and Microsoft Graph, through the SSRF guard |
| `pyyaml` | Config file and inventory |
| `a2wsgi` | WSGI entry point |

## Consequences

Memory use is higher than the Go binary (tens of megabytes more at idle) and deployment needs a Python runtime and a PostgreSQL server. In exchange the code is easier to extend for the team, and PostgreSQL gives proper concurrent writes, backups with `pg_dump`, and room to grow.

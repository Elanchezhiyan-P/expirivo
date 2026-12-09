# 1. Stack: Go, pure-Go SQLite, html/template, HTMX 2

Status: accepted

## Context

Expirivo must be one static binary with one SQLite file, low memory, trivial hosting, and no frontend toolchain.

## Decision

- Go with the standard library (`net/http` with the Go 1.22+ pattern mux, `log/slog`, `embed`, `html/template`).
- `modernc.org/sqlite` for a pure-Go driver (CGO stays off, cross-compilation is a flag away). WAL, a 5 second busy timeout, foreign keys and `BEGIN IMMEDIATE` transactions are set in the DSN.
- Embedded SQL migrations run at startup through a ~40 line runner instead of a migration library. Queries use `database/sql` with only `?` placeholders and ANSI types, so PostgreSQL can be added later; the DDL (`INTEGER PRIMARY KEY`) will then need per-dialect migration folders.
- `html/template` instead of templ: no generate step, no extra tool in CI. The cost is that template errors surface at runtime; every page template is parsed at startup, so a broken template fails fast, and handler tests render the main pages.
- HTMX **2.0.11** is vendored. GitHub marks 4.0.2 as the latest release, but the project still publishes 2.x as the npm `latest` channel and 4.x as `next`. Version 2 was chosen as the long-term-stable line; moving to 4 is a contained change (one vendored file, template attribute review) and should be its own ADR.
- `github.com/goccy/go-yaml` for YAML because `gopkg.in/yaml.v3` has had no release since 2022.

## Dependencies

| Module | Why |
|---|---|
| `modernc.org/sqlite` | Pure-Go SQLite driver |
| `golang.org/x/crypto` | Argon2id (the only non-stdlib crypto package allowed) |
| `github.com/goccy/go-yaml` | Config file and the YAML inventory |
| `github.com/coreos/go-oidc/v3` (M3) | OIDC discovery and ID token verification; see ADR 7 |
| `golang.org/x/oauth2` (M3) | Authorization code exchange with PKCE, used by go-oidc |
| `github.com/go-jose/go-jose/v4` (M3, tests and indirect) | JOSE primitives of go-oidc; tests use it to sign tokens in a mock provider |

## Consequences

Binary is about 15 MB; idle working set is about 15 MB. SQLite through a transpiled C runtime is slower than the C driver under heavy load, which is irrelevant at this workload.

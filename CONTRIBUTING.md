# Contributing

Thanks for helping. Please open an issue before starting anything large.

## Ground rules

- Keep it a single Python package on PostgreSQL, with no Node toolchain and no CDN assets.
- Prefer the standard library. A new dependency needs a one-line justification in the pull request and must be actively maintained.
- Never add a way to store secret values. Expirivo tracks metadata only.
- No speculative features beyond the current milestone (see the README status section).
- Record significant decisions as a short ADR in `docs/adr`.

## Workflow

```sh
ruff check .
ruff format --check .
python -m pytest
```

CI runs ruff and pytest. Set `EXPIRIVO_TEST_DATABASE_URL` to a disposable PostgreSQL database to run the suite on PostgreSQL; without it a temporary SQLite file is used. Threshold logic uses an injected clock; web tests use FastAPI's `TestClient`.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`. Keep commits small and focused. Do not add `Co-Authored-By` or other AI attribution trailers. The full Git workflow, including what must never be committed, is in [docs/git.md](docs/git.md).

## Reference projects

Feature ideas may be drawn from other open-source expiry trackers, but do not copy code, schema or assets from them. Check licences before reading anything you might be influenced by.

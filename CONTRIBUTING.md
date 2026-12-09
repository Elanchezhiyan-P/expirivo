# Contributing

Thanks for helping. Please open an issue before starting anything large.

## Ground rules

- Keep it one binary, one SQLite file, no CGO, no Node toolchain, no CDN assets.
- Standard library first. A new dependency needs a one-line justification in the pull request and must be actively maintained.
- Never add a way to store secret values. Expirivo tracks metadata only.
- No speculative features beyond the current milestone (see the README status section).
- Record significant decisions as a short ADR in `docs/adr`.

## Workflow

```sh
make fmt vet lint test
make race        # on Linux/macOS, or Windows with gcc
```

CI runs lint, `go test -race` and cross-compiles all six targets. Tests should be table driven where it fits. Threshold logic uses an injected clock; store tests use a temporary SQLite file; handler tests use `httptest`.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`. Keep commits small and focused. Do not add `Co-Authored-By` or other AI attribution trailers.

## Reference projects

Feature ideas may be drawn from other open-source expiry trackers, but do not copy code, schema or assets from them. Check licences before reading anything you might be influenced by.

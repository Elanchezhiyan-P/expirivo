# Working with Git

How this repository is managed. The commands are PowerShell; they work the same in Git Bash.

## The repository

- Remote: `origin` at `https://github.com/Elanchezhiyan-P/expirivo.git` (private).
- Main branch: `main`. It should always pass CI. CI runs `ruff check`, `ruff format --check` and `pytest` on every push to `main` and on every pull request (`.github/workflows/ci.yml`).

```powershell
git remote -v          # confirm where you push
git status             # what changed
git log --oneline -10  # recent history
```

## Never commit these

`.gitignore` already excludes them, but check `git status` before every commit:

| File | Why |
|---|---|
| `.env` | database password and other local settings |
| `master.key` and any `*.key` | encrypts saved channel secrets; losing it makes them unreadable, leaking it exposes them |
| `*.db`, `*.db-wal`, `*.db-shm` | local SQLite files |
| `.venv/`, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/` | local tooling |

If a secret was committed by mistake, do not just delete it in a new commit: it stays in history. Rotate the secret first (see [security.md](security.md) for key rotation), then rewrite history before pushing.

## Everyday workflow

Small changes can go straight to `main`. For anything larger, use a branch and a pull request.

```powershell
git switch -c feat/short-name        # start a branch
# ...edit, then check your work...
ruff check .
ruff format --check .
python -m pytest
git add -A                           # review with git status and git diff --staged first
git commit -m "feat: short summary"
git push -u origin feat/short-name   # first push of a branch
```

Then open a pull request into `main` on GitHub and wait for CI to pass.

To update your branch with the latest `main`:

```powershell
git fetch origin
git rebase origin/main               # or: git merge origin/main
```

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`.

- First line under about 72 characters, in the imperative: `fix: reject expired recovery codes`.
- Add a short body when the reason is not obvious: what changed and why, not how.
- Keep commits small and focused. Do not mix a refactor with a feature.
- Do not add `Co-Authored-By` or other AI attribution trailers.

## Before you push

1. `ruff check .` and `ruff format --check .` pass (run `ruff format .` to fix formatting).
2. `python -m pytest` passes. Set `EXPIRIVO_TEST_DATABASE_URL` to run on PostgreSQL like CI does for production-like checks.
3. `git status` shows no `.env`, key or database files.
4. If you changed the schema, a new Alembic migration is included and `tests/test_repo.py::test_migrations_match_models` passes.
5. User-visible changes have a line in [CHANGELOG.md](../CHANGELOG.md) under `[Unreleased]`.

## Releases

The project uses [Semantic Versioning](https://semver.org/). To cut a release:

```powershell
# 1. Move the [Unreleased] entries in CHANGELOG.md under a new version heading and bump the version in pyproject.toml and expirivo/__init__.py
git commit -am "chore: release 0.6.0"
git tag -a v0.6.0 -m "Expirivo 0.6.0"
git push origin main --tags
```

Pushing the tag runs `.github/workflows/release.yml`: it checks that the tag matches the version and that CHANGELOG.md has a section for it, publishes the image to `ghcr.io/elanchezhiyan-p/expirivo`, and creates the GitHub Release. It does not run the tests, so tag a commit that has passed CI.

Upgrading an existing installation is covered in [backup.md](backup.md): back up first, then restart; migrations run on startup.

## Line endings on Windows

Git may print `LF will be replaced by CRLF` warnings. They are harmless. To silence them and keep files consistent, set once:

```powershell
git config core.autocrlf input
```

## Undoing things safely

| Situation | Command |
|---|---|
| Unstage a file | `git restore --staged path` |
| Discard local edits to a file | `git restore path` (cannot be undone) |
| Fix the last commit message, not yet pushed | `git commit --amend` |
| Undo a pushed commit | `git revert <hash>` (adds a new commit, safe for shared history) |
| Look at an old version | `git show <hash>:path` |

Avoid `git push --force` on `main`. If you must rewrite history on your own branch, use `git push --force-with-lease`.

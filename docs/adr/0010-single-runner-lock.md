# 10. One evaluation runner at a time

Status: accepted

## Context

`run_once` checks whether an alert was sent, sends it, then records it. Passenger starts a scheduler in every worker process, and `check` can run next to `serve`, so two runners could both pass the check and send. The unique key on `alerts` only rejected the second record, and the resulting error aborted that run.

`run_once` commits after each item, so a transaction-level advisory lock would be released at the first commit.

## Decision

- `run_lock` (in `db.py`) is held for the whole of `run_once`, including the source refresh.
- PostgreSQL: a session-level `pg_try_advisory_lock` on a dedicated autocommit connection, released on the same connection when the run ends. The key is a fixed number plus a hash of the current schema.
- SQLite: an in-process lock for each database URL.
- `serve` skips a tick when the lock is taken. `check` waits up to 60 seconds, then exits 2.

## Consequences

- Session-level advisory locks do not work through PgBouncer in transaction pooling mode (or any pooler that moves a client between server connections): the lock and the unlock can reach different sessions. Connect Expirivo directly to PostgreSQL or use session pooling.
- Several processes sharing one SQLite file are not protected yet.
- Delivery stays at-least-once: a crash between sending and committing the record sends that alert again.
- If the lock connection drops during a run, PostgreSQL releases the lock and another runner can start.
- Source refreshes started from the web UI (`refresh_by_name`) do not take the lock; they send no alerts.
- The health page shows the last run of the process serving the request, which may be one that has only skipped ticks.

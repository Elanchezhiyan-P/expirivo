# Backup, restore and upgrades

Everything Expirivo knows is in PostgreSQL, except the master key. You need both to restore a working system.

## What to back up

| Item | How | Notes |
|---|---|---|
| The database | `pg_dump` | Items, users, channels (secrets are encrypted), alerts, the audit log |
| The master key | Copy `master.key` (created and shown once by first-run setup, or your `EXPIRIVO_MASTER_KEY` value) to a password manager or vault | Without it the saved webhook URLs, SMTP passwords and calendar link cannot be decrypted. Store it apart from the database dump |
| `.env` / environment | Your secrets manager | Contains the database URL |

## Back up

```sh
pg_dump --format=custom --file=expirivo-$(date +%F).dump "$EXPIRIVO_DATABASE_URL"
```

On Windows PowerShell:

```powershell
pg_dump --format=custom --file="expirivo-$(Get-Date -Format yyyy-MM-dd).dump" $env:EXPIRIVO_DATABASE_URL
```

Run it daily from cron or Task Scheduler and keep several copies. A dump taken while Expirivo is running is consistent.

## Restore

1. Create an empty database: `createdb expirivo`.
2. Restore: `pg_restore --dbname="$EXPIRIVO_DATABASE_URL" --no-owner expirivo-2026-01-01.dump`.
3. Put the original master key in place, then start Expirivo. Migrations run at startup and bring an older dump up to date.

Test a restore into a scratch database now and then. A backup you have never restored is a guess.

## Upgrades

Take a backup first, install the new version and start it. Schema changes are applied automatically at startup. To go back, restore the backup and start the older version.

The upgrade that adds organisations moves your data into one organisation and cannot be reversed by a migration.

## Rotating the master key

```sh
EXPIRIVO_MASTER_KEY_OLD=<old key> EXPIRIVO_MASTER_KEY=<new key> python -m expirivo rotate-key
```

Keep both keys until the command reports success, and back up the database before you run it.

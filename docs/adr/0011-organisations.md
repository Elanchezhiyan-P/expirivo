# 11. Organisations in one shared database

Status: accepted

## Context

Expirivo is to serve several customers from one installation. No customer may read or change another's data.

## Decision

- One database. Every tenant table carries `org_id`. People are global and join organisations through `memberships`, which hold their role.
- The application filters every query to the session's organisation and stamps new rows (`expirivo/tenancy.py`). A session with no organisation sees no tenant rows.
- PostgreSQL row level security enforces the same rule again, driven by the `app.org_id` setting of each transaction.
- Looking across organisations is explicit (`tenancy.system`), and limited to finding a token or calendar link, a person's memberships, the demo check and key rotation.
- The YAML inventory and Entra ID are server configuration, so they belong to the first organisation. TLS and domain targets belong to whoever added them.

## Consequences

- A PostgreSQL superuser, or a role with `BYPASSRLS`, ignores row level security. Run Expirivo as an ordinary role that owns its database; it logs a warning otherwise.
- SQLite has only the application filter.
- An administrator cannot reset the password or two-factor sign-in of someone who also belongs to another organisation.
- Upgrading cannot be undone by migrating down. Back up first.

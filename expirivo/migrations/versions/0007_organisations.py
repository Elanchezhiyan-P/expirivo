"""organisations, memberships and tenant isolation

Existing data moves into one organisation, and each user's role becomes their membership in it.

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op

from expirivo.models import UTCDateTime, now_utc

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

# Settings that belong to an organisation; the rest of ``settings`` stays with the server.
ORG_KEYS = ("default_thresholds", "digest_enabled", "digest_day", "digest_last", "owner_emails", "feed_token")
TENANT_TABLES = (
    "items",
    "item_tags",
    "channels",
    "alerts",
    "targets",
    "api_tokens",
    "renewals",
    "audit_log",
    "saved_filters",
)
# Lets batch mode name the unnamed UNIQUE constraints of migration 0001 the way PostgreSQL did.
NAMING = {"uq": "%(table_name)s_%(column_0_name)s_key"}


def _org_column(*, nullable: bool = False) -> sa.Column:
    return sa.Column("org_id", sa.Integer, nullable=nullable)


def upgrade() -> None:
    organisations = op.create_table(
        "organisations",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("created_at", UTCDateTime, nullable=False),
    )
    op.bulk_insert(organisations, [{"name": "My organisation", "created_at": now_utc()}])
    first = op.get_bind().scalar(sa.text("SELECT min(id) FROM organisations"))

    op.create_table(
        "memberships",
        sa.Column("org_id", sa.Integer, sa.ForeignKey("organisations.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("created_at", UTCDateTime, nullable=False),
    )
    op.create_index("ix_memberships_user_id", "memberships", ["user_id"])
    op.create_index("ix_memberships_org_id", "memberships", ["org_id"])
    op.execute(
        sa.text(
            "INSERT INTO memberships (org_id, user_id, role, created_at) SELECT :org, id, role, created_at FROM users"
        ).bindparams(org=first)
    )
    with op.batch_alter_table("users") as batch:
        batch.drop_column("role")
    op.add_column("sessions", _org_column(nullable=True))

    op.create_table(
        "org_settings",
        sa.Column("org_id", sa.Integer, sa.ForeignKey("organisations.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", sa.Text, nullable=False),
    )
    op.create_index("ix_org_settings_org_id", "org_settings", ["org_id"])
    keys = sa.bindparam("keys", expanding=True, value=list(ORG_KEYS))
    copy = "INSERT INTO org_settings (org_id, key, value) SELECT :org, key, value FROM settings WHERE key IN :keys"
    op.execute(sa.text(copy).bindparams(keys, org=first))
    op.execute(sa.text("DELETE FROM settings WHERE key IN :keys").bindparams(keys))

    op.drop_index("ux_items_source_external", "items")
    for table in TENANT_TABLES:
        op.add_column(table, _org_column(nullable=True))
        op.execute(sa.text(f"UPDATE {table} SET org_id = :org").bindparams(org=first))  # noqa: S608 - fixed names
        with op.batch_alter_table(table, naming_convention=NAMING) as batch:
            batch.alter_column("org_id", existing_type=sa.Integer, nullable=False)
            batch.create_foreign_key(f"fk_{table}_org_id", "organisations", ["org_id"], ["id"], ondelete="CASCADE")
            if table == "channels":
                batch.drop_constraint("channels_name_key", type_="unique")
                batch.create_unique_constraint("ux_channel_org_name", ["org_id", "name"])
            if table == "targets":
                batch.drop_constraint("ux_target_kind_value", type_="unique")
                batch.create_unique_constraint("ux_target_org_kind_value", ["org_id", "kind", "value"])
        op.create_index(f"ix_{table}_org_id", table, ["org_id"])
    op.create_index(
        "ux_items_source_external",
        "items",
        ["org_id", "source", "external_id"],
        unique=True,
        postgresql_where=sa.text("external_id <> ''"),
        sqlite_where=sa.text("external_id <> ''"),
    )

    if op.get_bind().dialect.name == "postgresql":
        _row_level_security()


def _row_level_security() -> None:
    """A second barrier behind the application's own filtering. Superusers are not bound by it."""
    setting = "current_setting('app.org_id', true)"
    rule = f"{setting} = '*' OR org_id = CAST(NULLIF(NULLIF({setting}, ''), '*') AS integer)"
    for table in (*TENANT_TABLES, "org_settings"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {table} USING ({rule}) WITH CHECK ({rule})")


def downgrade() -> None:
    raise NotImplementedError("organisations cannot be merged back: restore the backup taken before upgrading")

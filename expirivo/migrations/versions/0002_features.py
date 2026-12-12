"""renewals, audit log, saved filters, snooze, sessions detail, two-factor columns

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

from expirivo.models import UTCDateTime

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_secret_enc", sa.Text, nullable=False, server_default=""))
    op.add_column("users", sa.Column("totp_enabled", sa.Boolean, nullable=False, server_default=sa.false()))
    op.add_column("users", sa.Column("totp_last_step", sa.Integer, nullable=False, server_default="0"))
    op.add_column("sessions", sa.Column("user_agent", sa.String(200), nullable=False, server_default=""))
    op.add_column("sessions", sa.Column("ip", sa.String(64), nullable=False, server_default=""))
    op.add_column("items", sa.Column("snoozed_until", sa.Date, nullable=True))

    op.create_table(
        "renewals",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("item_id", sa.Integer, sa.ForeignKey("items.id", ondelete="CASCADE"), nullable=False),
        sa.Column("old_expiry", sa.Date, nullable=False),
        sa.Column("new_expiry", sa.Date, nullable=False),
        sa.Column("renewed_at", UTCDateTime, nullable=False),
        sa.Column("renewed_by", sa.String(64), nullable=False),
    )
    op.create_index("ix_renewals_item_id", "renewals", ["item_id"])

    op.create_table(
        "audit_log",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("at", UTCDateTime, nullable=False),
        sa.Column("actor", sa.String(64), nullable=False),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("target", sa.String(200), nullable=False),
        sa.Column("detail", sa.Text, nullable=False),
    )
    op.create_index("ix_audit_log_at", "audit_log", ["at"])

    op.create_table(
        "saved_filters",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(60), nullable=False),
        sa.Column("query", sa.String(500), nullable=False),
        sa.UniqueConstraint("user_id", "name", name="ux_saved_filter_user_name"),
    )
    op.create_index("ix_saved_filters_user_id", "saved_filters", ["user_id"])


def downgrade() -> None:
    op.drop_table("saved_filters")
    op.drop_table("audit_log")
    op.drop_table("renewals")
    op.drop_column("items", "snoozed_until")
    op.drop_column("sessions", "ip")
    op.drop_column("sessions", "user_agent")
    op.drop_column("users", "totp_last_step")
    op.drop_column("users", "totp_enabled")
    op.drop_column("users", "totp_secret_enc")

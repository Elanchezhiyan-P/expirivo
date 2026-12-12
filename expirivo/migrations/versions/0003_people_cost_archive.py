"""owner email, renewal cost, archived items and per-recipient alerts

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op

from expirivo.models import UTCDateTime

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("items", sa.Column("owner_email", sa.String(254), nullable=False, server_default=""))
    op.add_column("items", sa.Column("cost_minor", sa.BigInteger, nullable=False, server_default="0"))
    op.add_column("items", sa.Column("currency", sa.String(3), nullable=False, server_default=""))
    op.add_column("items", sa.Column("archived_at", UTCDateTime, nullable=True))
    with op.batch_alter_table("alerts") as batch:
        batch.add_column(sa.Column("recipient", sa.String(254), nullable=False, server_default=""))
        batch.drop_constraint("ux_alert_key", type_="unique")
        batch.create_unique_constraint(
            "ux_alert_key", ["item_id", "threshold", "expiry_date", "channel_id", "recipient"]
        )


def downgrade() -> None:
    with op.batch_alter_table("alerts") as batch:
        batch.drop_constraint("ux_alert_key", type_="unique")
        batch.create_unique_constraint("ux_alert_key", ["item_id", "threshold", "expiry_date", "channel_id"])
        batch.drop_column("recipient")
    op.drop_column("items", "archived_at")
    op.drop_column("items", "currency")
    op.drop_column("items", "cost_minor")
    op.drop_column("items", "owner_email")

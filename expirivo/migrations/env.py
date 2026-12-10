"""Alembic environment: runs on a connection handed in by expirivo.db.migrate()."""

from alembic import context

from expirivo.models import Base

config = context.config
target_metadata = Base.metadata


def run() -> None:
    connection = config.attributes.get("connection")
    if connection is None:
        raise RuntimeError("run migrations through expirivo.db.migrate()")
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


run()

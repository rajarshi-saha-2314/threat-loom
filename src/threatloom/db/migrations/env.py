"""Alembic environment: runs migrations with the app's own async engine settings.

The URL comes from `threatloom.config` (DATABASE_URL), never from a config file, so there
is exactly one place secrets come from. Tests point DATABASE_URL at a throwaway container.
"""

import asyncio

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from threatloom.config import get_settings
from threatloom.db.models import Base

target_metadata = Base.metadata


def _url() -> str:
    # A URL passed programmatically (tests: Config.attributes["database_url"]) wins.
    configured: str | None = context.config.attributes.get("database_url")
    return configured or get_settings().database_url.get_secret_value()


def run_migrations_offline() -> None:
    """Emit SQL to stdout instead of executing it (`alembic upgrade head --sql`)."""
    context.configure(
        url=_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def _do_run_migrations(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    engine = create_async_engine(_url(), poolclass=pool.NullPool)
    async with engine.connect() as connection:
        await connection.run_sync(_do_run_migrations)
    await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())

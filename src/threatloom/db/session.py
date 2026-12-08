"""Async engine and session factory.

One engine per process (it owns the connection pool). Created lazily so importing the
package never opens a connection, and so tests can point DATABASE_URL elsewhere first.
"""

from functools import lru_cache

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from threatloom.config import get_settings


def make_engine(url: str) -> AsyncEngine:
    # pool_pre_ping: survive Postgres restarts without serving dead connections.
    return create_async_engine(url, pool_pre_ping=True)


@lru_cache
def get_engine() -> AsyncEngine:
    return make_engine(get_settings().database_url.get_secret_value())


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(get_engine(), expire_on_commit=False)

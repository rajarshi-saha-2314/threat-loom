"""Integration fixtures: a throwaway Postgres (same pgvector image as compose and prod)
started once per test session, migrated with the real Alembic migrations.

Needs Docker. Each test gets a clean `events` table.
"""

from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from testcontainers.community.postgres import PostgresContainer

from threatloom.db.session import make_engine

ROOT = Path(__file__).parents[2]
PG_IMAGE = "pgvector/pgvector:pg16"


def alembic_config(database_url: str) -> Config:
    cfg = Config(toml_file=str(ROOT / "pyproject.toml"))
    cfg.attributes["database_url"] = database_url
    return cfg


@pytest.fixture(scope="session")
def postgres_url() -> Iterator[str]:
    # Throwaway container on localhost for this test session only.
    container = PostgresContainer(
        PG_IMAGE,
        username="test",
        password="test",  # noqa: S106  # pragma: allowlist secret
        dbname="test",
        driver=None,
    )
    with container as pg:
        host = pg.get_container_host_ip()
        port = pg.get_exposed_port(5432)
        url = f"postgresql+asyncpg://test:test@{host}:{port}/test"  # pragma: allowlist secret
        command.upgrade(alembic_config(url), "head")
        yield url


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def engine(postgres_url: str) -> AsyncIterator[AsyncEngine]:
    eng = make_engine(postgres_url)
    async with eng.begin() as conn:
        await conn.execute(text("TRUNCATE events RESTART IDENTITY"))
    yield eng
    await eng.dispose()


@pytest.fixture
async def session(engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        yield s

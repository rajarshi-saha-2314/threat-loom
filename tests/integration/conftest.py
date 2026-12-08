"""Integration fixtures: a throwaway Postgres (same pgvector image as compose and prod)
started once per test session, migrated with the real Alembic migrations.

Needs Docker. Each test starts with empty tables.
"""

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from testcontainers.community.postgres import PostgresContainer

from threatloom.api.main import create_app
from threatloom.api.security import create_access_token, hash_password
from threatloom.config import Settings
from threatloom.db.models import Base
from threatloom.db.repositories.users import UserRepository
from threatloom.db.session import make_engine
from threatloom.llm.fake import FakeChatModel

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
        password="test",  # pragma: allowlist secret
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
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    async with eng.begin() as conn:
        await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY"))
    yield eng
    await eng.dispose()


@pytest.fixture
async def session(engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        yield s


@pytest.fixture
def sessions(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
def api_settings() -> Settings:
    return Settings(  # type: ignore[call-arg]
        environment="test",
        log_level="WARNING",
        ingest_api_key="test-ingest-key-0123456789",  # pragma: allowlist secret
        _env_file=None,
    )


@pytest.fixture
def fake_llm() -> FakeChatModel:
    return FakeChatModel(reply="Recon burst by a compromised key (T1087). Rotate the key.")


@pytest.fixture
async def api(
    api_settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    fake_llm: FakeChatModel,
) -> AsyncIterator[httpx2.AsyncClient]:
    from .test_detection_api import stand_in_models

    app = create_app(
        api_settings,
        sessionmaker=sessions,
        llm=fake_llm,
        detection_models_loader=stand_in_models,
    )
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://test/api") as client:
        yield client


MakeUser = Callable[..., Awaitable[dict[str, str]]]


@pytest.fixture
def make_user(sessions: async_sessionmaker[AsyncSession], api_settings: Settings) -> MakeUser:
    """Create a user and return Authorization headers for them."""

    async def _make(role: str = "analyst", email: str | None = None) -> dict[str, str]:
        async with sessions() as session:
            user = await UserRepository(session).create(
                email or f"{role}@example.com", hash_password("correct horse battery"), role
            )
            await session.commit()
        token, _ = create_access_token(user.id, user.role, api_settings)
        return {"Authorization": f"Bearer {token}"}

    return _make


T0 = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)


def cloudtrail_record(
    n: int,
    *,
    user: str = "alice",
    event_name: str = "ListBuckets",
    source: str = "s3.amazonaws.com",
    minutes: float = 0,
    region: str = "us-east-1",
    error: str | None = None,
    user_agent: str = "aws-cli/2.17.0",
) -> dict[str, Any]:
    """A minimal valid CloudTrail record for an IAM user."""
    record: dict[str, Any] = {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": f"AIDA{user.upper()}",
            "arn": f"arn:aws:iam::123456789012:user/{user}",
            "accountId": "123456789012",
            "userName": user,
        },
        "eventTime": (T0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": event_name,
        "awsRegion": region,
        "sourceIPAddress": "198.51.100.10",
        "userAgent": user_agent,
        "eventID": f"00000000-0000-4000-8000-{n:012d}",
        "readOnly": event_name.startswith(("List", "Get", "Describe")),
        "eventType": "AwsApiCall",
        "recipientAccountId": "123456789012",
    }
    if error:
        record["errorCode"] = error
    return record

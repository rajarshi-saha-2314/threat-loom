from datetime import UTC, datetime, timedelta

import jwt
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatloom.config import Settings
from threatloom.db.models import User

from .conftest import MakeUser

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

PASSWORD = "correct horse battery"  # pragma: allowlist secret
NEW_PASSWORD = "a-long-enough-password"  # pragma: allowlist secret
WEAK_PASSWORD = "short"  # pragma: allowlist secret


async def test_login_returns_a_token_that_authenticates(api, make_user: MakeUser) -> None:  # type: ignore[no-untyped-def]
    await make_user("analyst", "Alice@Example.com")
    response = await api.post(
        "/auth/login",
        data={
            "username": "alice@example.com",
            "password": PASSWORD,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer" and body["role"] == "analyst"
    me = await api.get("/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.json()["email"] == "alice@example.com"


@pytest.mark.parametrize(
    ("username", "password"),
    [("alice@example.com", "wrong password!!"), ("nobody@example.com", PASSWORD)],
)
async def test_login_failures_look_identical(  # type: ignore[no-untyped-def]
    api, make_user: MakeUser, username: str, password: str
) -> None:
    await make_user("analyst", "alice@example.com")
    response = await api.post("/auth/login", data={"username": username, "password": password})
    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect email or password"


async def test_protected_routes_reject_missing_forged_and_expired_tokens(  # type: ignore[no-untyped-def]
    api, make_user: MakeUser, api_settings: Settings
) -> None:
    assert (await api.get("/findings")).status_code == 401
    forged = jwt.encode({"sub": "1", "role": "admin"}, "not-the-secret" * 3, algorithm="HS256")
    assert (
        await api.get("/findings", headers={"Authorization": f"Bearer {forged}"})
    ).status_code == 401
    now = datetime.now(UTC)
    expired = jwt.encode(
        {
            "sub": "1",
            "iss": "threatloom",
            "iat": now - timedelta(hours=2),
            "exp": now - timedelta(hours=1),
        },
        api_settings.jwt_secret.get_secret_value(),
        algorithm="HS256",
    )
    assert (
        await api.get("/findings", headers={"Authorization": f"Bearer {expired}"})
    ).status_code == 401
    unsigned = jwt.encode({"sub": "1", "iss": "threatloom"}, None, algorithm="none")
    assert (
        await api.get("/findings", headers={"Authorization": f"Bearer {unsigned}"})
    ).status_code == 401


async def test_deactivated_user_is_locked_out_immediately(  # type: ignore[no-untyped-def]
    api, make_user: MakeUser, sessions: async_sessionmaker[AsyncSession]
) -> None:
    headers = await make_user("analyst")
    assert (await api.get("/findings", headers=headers)).status_code == 200
    async with sessions() as session:
        await session.execute(update(User).values(is_active=False))
        await session.commit()
    assert (await api.get("/findings", headers=headers)).status_code == 401


async def test_only_admins_can_register_users(api, make_user: MakeUser) -> None:  # type: ignore[no-untyped-def]
    admin = await make_user("admin")
    analyst = await make_user("analyst")
    body = {
        "email": "bob@example.com",
        "password": NEW_PASSWORD,
        "role": "viewer",
    }
    assert (await api.post("/auth/register", json=body, headers=analyst)).status_code == 403
    created = await api.post("/auth/register", json=body, headers=admin)
    assert created.status_code == 201 and created.json()["role"] == "viewer"
    assert (await api.post("/auth/register", json=body, headers=admin)).status_code == 409
    weak = {**body, "email": "carol@example.com", "password": WEAK_PASSWORD}
    assert (await api.post("/auth/register", json=weak, headers=admin)).status_code == 422


async def test_viewer_is_read_only(api, make_user: MakeUser) -> None:  # type: ignore[no-untyped-def]
    viewer = await make_user("viewer")
    assert (await api.get("/findings", headers=viewer)).status_code == 200
    response = await api.patch("/findings/1", json={"status": "dismissed"}, headers=viewer)
    assert response.status_code == 403

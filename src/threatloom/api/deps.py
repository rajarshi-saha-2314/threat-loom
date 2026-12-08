"""FastAPI dependencies: settings, DB session, LLM, current user and role guards.

Everything is taken from `app.state` (set up by `create_app`), so tests can build an app
with a test database and a fake LLM without monkeypatching globals.
"""

import hmac
from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Annotated, Any

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.api.security import InvalidTokenError, decode_access_token
from threatloom.config import Settings
from threatloom.db.models import ROLES, User
from threatloom.db.repositories.users import UserRepository
from threatloom.llm.base import ChatModel

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login", auto_error=False)


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.sessionmaker() as session:
        yield session


def get_llm(request: Request) -> ChatModel:
    llm: ChatModel = request.app.state.llm
    return llm


SettingsDep = Annotated[Settings, Depends(get_settings)]
SessionDep = Annotated[AsyncSession, Depends(get_session)]
LlmDep = Annotated[ChatModel, Depends(get_llm)]

_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


async def get_current_user(
    token: Annotated[str | None, Depends(oauth2_scheme)],
    session: SessionDep,
    settings: SettingsDep,
) -> User:
    if not token:
        raise _UNAUTHORIZED
    try:
        claims = decode_access_token(token, settings)
        user_id = int(claims["sub"])
    except (InvalidTokenError, ValueError):
        raise _UNAUTHORIZED from None
    user = await UserRepository(session).get(user_id)
    if user is None or not user.is_active:
        raise _UNAUTHORIZED
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_role(minimum: str) -> Callable[..., Coroutine[Any, Any, User]]:
    """Dependency allowing `minimum` and every more privileged role (viewer < analyst < admin)."""
    if minimum not in ROLES:
        raise ValueError(f"unknown role {minimum}")
    rank = ROLES.index(minimum)

    async def guard(user: CurrentUser) -> User:
        if ROLES.index(user.role) < rank:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires role {minimum} or higher")
        return user

    return guard


Viewer = Annotated[User, Depends(require_role("viewer"))]
Analyst = Annotated[User, Depends(require_role("analyst"))]
Admin = Annotated[User, Depends(require_role("admin"))]


async def require_ingest_key(
    settings: SettingsDep, x_ingest_key: Annotated[str | None, Header()] = None
) -> None:
    """Service authentication for the S3-triggered Lambda (a shared secret from Secrets
        Manager, compared in constant time). The endpoint is off when no key (or an empty or
    short one) is configured, so a blank env var can never mean "accept an empty key"."""
    expected = settings.ingest_api_key
    if expected is None or len(expected.get_secret_value()) < 16:  # unset, empty or too weak
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Ingest endpoint disabled")
    if x_ingest_key is None or not hmac.compare_digest(
        x_ingest_key.encode(), expected.get_secret_value().encode()
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid ingest key")

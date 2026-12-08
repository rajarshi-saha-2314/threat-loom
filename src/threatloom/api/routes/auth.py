"""Authentication: log in for a JWT, see who you are, and (admins) create users.

There is no open self-registration: a security tool should not let strangers create
accounts. The first admin is created from the command line
(`python -m threatloom.api.cli create-user`), then admins add analysts and viewers here.
"""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr, Field

from threatloom.api.deps import Admin, CurrentUser, SessionDep, SettingsDep
from threatloom.api.security import (
    DUMMY_HASH,
    create_access_token,
    hash_password,
    verify_password,
)
from threatloom.db.repositories.audit import AuditRepository
from threatloom.db.repositories.users import UserRepository

router = APIRouter(prefix="/auth", tags=["auth"])


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 (OAuth2 token type, not a secret)
    expires_in: int
    role: str


class UserOut(BaseModel):
    id: int
    email: str
    role: str
    is_active: bool


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    role: Literal["viewer", "analyst", "admin"] = "analyst"


@router.post("/login", response_model=TokenResponse)
async def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    session: SessionDep,
    settings: SettingsDep,
) -> TokenResponse:
    """OAuth2 password flow (form fields `username` = email, `password`)."""
    user = await UserRepository(session).by_email(form.username)
    # Always run one hash verification so timing does not reveal whether the email exists.
    valid = verify_password(user.password_hash if user else DUMMY_HASH, form.password)
    if user is None or not valid or not user.is_active:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token, expires_in = create_access_token(user.id, user.role, settings)
    return TokenResponse(access_token=token, expires_in=expires_in, role=user.role)


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser) -> UserOut:
    return UserOut(id=user.id, email=user.email, role=user.role, is_active=user.is_active)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(body: RegisterRequest, admin: Admin, session: SessionDep) -> UserOut:
    users = UserRepository(session)
    if await users.by_email(body.email) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "A user with this email already exists")
    user = await users.create(body.email, hash_password(body.password), body.role)
    await AuditRepository(session).record(
        admin.email, "user.created", "user", user.id, {"email": user.email, "role": user.role}
    )
    await session.commit()
    return UserOut(id=user.id, email=user.email, role=user.role, is_active=user.is_active)

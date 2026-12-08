"""Data access for `users`."""

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import User


class UserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get(self, user_id: int) -> User | None:
        return await self.session.get(User, user_id)

    async def by_email(self, email: str) -> User | None:
        return await self.session.scalar(select(User).where(User.email == email.lower()))

    async def create(self, email: str, password_hash: str, role: str) -> User:
        user = User(email=email.lower(), password_hash=password_hash, role=role)
        self.session.add(user)
        await self.session.flush()
        return user

    async def count(self) -> int:
        return await self.session.scalar(select(func.count()).select_from(User)) or 0

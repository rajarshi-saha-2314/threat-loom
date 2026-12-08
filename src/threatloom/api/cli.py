"""Admin command line for things that must not be possible over the API without a login.

    python -m threatloom.api.cli create-user admin@example.com --role admin

The password is read from the THREATLOOM_PASSWORD environment variable or prompted for
(never passed as an argument, so it does not end up in shell history or `ps`).
"""

import argparse
import asyncio
import getpass
import os
import sys

from threatloom.api.security import hash_password
from threatloom.db.repositories.users import UserRepository
from threatloom.db.session import get_sessionmaker


async def create_user(email: str, password: str, role: str) -> int:
    async with get_sessionmaker()() as session:
        users = UserRepository(session)
        if await users.by_email(email) is not None:
            raise SystemExit(f"user {email} already exists")
        user = await users.create(email, hash_password(password), role)
        await session.commit()
        return user.id


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    cu = sub.add_parser("create-user")
    cu.add_argument("email")
    cu.add_argument("--role", choices=["viewer", "analyst", "admin"], default="analyst")
    args = parser.parse_args(argv)

    password = os.environ.get("THREATLOOM_PASSWORD") or getpass.getpass("Password: ")
    if len(password) < 12:
        raise SystemExit("password must be at least 12 characters")
    user_id = asyncio.run(create_user(args.email, password, args.role))
    print(f"created user {user_id} ({args.email}, {args.role})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

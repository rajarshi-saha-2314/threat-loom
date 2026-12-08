from datetime import UTC, datetime, timedelta

import jwt
import pytest

from threatloom.api.security import (
    InvalidTokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from threatloom.config import DEV_JWT_SECRET, Settings

SHORT_SECRET = "short"  # pragma: allowlist secret


def make_settings(**kwargs: object) -> Settings:
    return Settings(_env_file=None, **kwargs)  # type: ignore[arg-type]


def test_password_hash_is_salted_argon2id_and_verifies() -> None:
    h1, h2 = hash_password("s3cret-passphrase"), hash_password("s3cret-passphrase")
    assert h1 != h2 and h1.startswith("$argon2id$")
    assert verify_password(h1, "s3cret-passphrase")
    assert not verify_password(h1, "wrong")
    assert not verify_password("not-a-hash", "s3cret-passphrase")


def test_token_round_trip_and_tampering() -> None:
    settings = make_settings()
    token, lifetime = create_access_token(42, "analyst", settings)
    claims = decode_access_token(token, settings)
    assert claims["sub"] == "42" and claims["role"] == "analyst" and lifetime == 3600
    other = make_settings(jwt_secret="x" * 40)
    with pytest.raises(InvalidTokenError):
        decode_access_token(token, other)
    header, payload, sig = token.split(".")
    with pytest.raises(InvalidTokenError):
        decode_access_token(f"{header}.{payload}x.{sig}", settings)


def test_alg_none_and_missing_claims_are_rejected() -> None:
    settings = make_settings()
    unsigned = jwt.encode({"sub": "1", "iss": "threatloom"}, None, algorithm="none")
    with pytest.raises(InvalidTokenError):
        decode_access_token(unsigned, settings)
    now = datetime.now(UTC)
    no_iss = jwt.encode(
        {"sub": "1", "iat": now, "exp": now + timedelta(minutes=5)},
        settings.jwt_secret.get_secret_value(),
        algorithm="HS256",
    )
    with pytest.raises(InvalidTokenError):
        decode_access_token(no_iss, settings)


def test_production_refuses_dev_or_short_jwt_secret() -> None:
    with pytest.raises(ValueError, match="must be set in production"):
        make_settings(environment="prod", jwt_secret=DEV_JWT_SECRET)
    with pytest.raises(ValueError, match="at least 32"):
        make_settings(jwt_secret=SHORT_SECRET)
    assert make_settings(environment="prod", jwt_secret="y" * 48).environment == "prod"


@pytest.mark.parametrize("configured", [None, "", "short"])
def test_ingest_endpoint_is_disabled_without_a_strong_key(configured: str | None) -> None:
    import asyncio

    from fastapi import HTTPException

    from threatloom.api.deps import require_ingest_key

    settings = make_settings(ingest_api_key=configured)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(require_ingest_key(settings, x_ingest_key=configured or ""))
    assert exc.value.status_code == 503

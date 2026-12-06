"""Application settings loaded from environment variables (and `.env` in local dev).

Why pydantic-settings: one typed object is the single source of truth for config, values
are validated at start-up (fail fast on a bad DATABASE_URL), and secrets are wrapped in
`SecretStr` so they never appear in logs or reprs. In production the `.env` file is
written from AWS Secrets Manager by `deploy/fetch_secrets.sh`.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ThreatLoom"
    environment: Literal["dev", "test", "prod"] = "dev"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Every route is mounted under this prefix inside the app, and Caddy forwards
    # https://<domain>/api/* unchanged, so local and deployed URLs are identical.
    api_prefix: str = "/api"

    database_url: SecretStr = Field(
        default=SecretStr("postgresql+asyncpg://threatloom:threatloom@localhost:5432/threatloom"),
        description="SQLAlchemy async URL; always overridden from the environment when deployed.",
    )
    mlflow_tracking_uri: str = "http://localhost:5000"
    aws_region: str = "ap-south-1"


@lru_cache
def get_settings() -> Settings:
    """Cached so settings are parsed once; tests call `get_settings.cache_clear()` to reload."""
    return Settings()

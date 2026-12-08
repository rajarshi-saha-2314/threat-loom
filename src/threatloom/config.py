"""Application settings loaded from environment variables (and `.env` in local dev).

Why pydantic-settings: one typed object is the single source of truth for config, values
are validated at start-up (fail fast on a bad DATABASE_URL), and secrets are wrapped in
`SecretStr` so they never appear in logs or reprs. In production the `.env` file is
written from AWS Secrets Manager by `deploy/fetch_secrets.sh`.
"""

from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_JWT_SECRET = "dev-only-insecure-jwt-secret-change-me-0000"  # noqa: S105  # pragma: allowlist secret


class ScanTarget(BaseModel):
    """Something the exposure agent may scan: a local project directory or a container image."""

    path: str | None = None
    image: str | None = None
    github_repo: str | None = None  # owner/name, where approved issues are opened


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

    # --- Auth -------------------------------------------------------------------------
    # HS256 signing key for access tokens. The dev default is refused in prod (see below).
    jwt_secret: SecretStr = SecretStr(DEV_JWT_SECRET)
    jwt_algorithm: Literal["HS256"] = "HS256"
    access_token_minutes: int = Field(default=60, ge=5, le=24 * 60)
    # Machine-to-machine key for POST /api/ingest (the S3-triggered Lambda). Unset = the
    # endpoint is disabled.
    ingest_api_key: SecretStr | None = None

    # --- LLM (Amazon Bedrock) ---------------------------------------------------------
    # "fake" is a deterministic offline model: the default everywhere except the deployed
    # stack, so tests, CI and local dev can never spend money on Bedrock by accident.
    llm_provider: Literal["fake", "bedrock"] = "fake"
    bedrock_region: str = "ap-south-1"
    chat_model: str = "anthropic.claude-haiku-5-5"
    embedding_model: str = "amazon.titan-embed-text-v2:0"
    embedding_dimensions: int = 1024
    llm_max_tokens: int = 1024

    # --- Exposure agent ---------------------------------------------------------------
    # Only these named targets can be scanned (an API caller can never pass a path).
    # JSON, e.g. {"deal-drift": {"path": "/srv/repos/deal-drift", "github_repo": "me/deal-drift"}}
    scan_targets: dict[str, ScanTarget] = Field(default_factory=dict)
    nvd_api_key: SecretStr | None = None  # optional: 10x higher NVD rate limit

    # --- Human-in-the-loop remediation ------------------------------------------------
    github_token: SecretStr | None = None  # fine-grained PAT, issues:write only; unset = dry run
    # Four-eyes: the approver must differ from the requester. Recommended for teams; off by
    # default so a single-user demo can approve its own requests (still audited).
    approval_four_eyes: bool = False

    @model_validator(mode="after")
    def _no_dev_secrets_in_prod(self) -> "Settings":
        if self.environment == "prod" and self.jwt_secret.get_secret_value() == DEV_JWT_SECRET:
            raise ValueError("JWT_SECRET must be set in production")
        if len(self.jwt_secret.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters")
        return self


@lru_cache
def get_settings() -> Settings:
    """Cached so settings are parsed once; tests call `get_settings.cache_clear()` to reload."""
    return Settings()

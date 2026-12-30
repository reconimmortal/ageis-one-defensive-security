"""AEGIS ONE — Configuration & Environment Management Module.

Follows strict 12-factor principles and Pydantic v2 settings validation.
Never stores or logs raw secrets.
"""

from typing import Any, Dict, List, Optional

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central Application Settings for AEGIS ONE Management Plane."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    # Core Platform Settings
    AEGIS_ENV: str = Field(
        default="development", description="Runtime environment: development | staging | production | testing"
    )
    AEGIS_DEBUG: bool = Field(default=False, description="Enable debug diagnostics (strictly False in production)")
    AEGIS_PLATFORM_NAME: str = Field(default="AEGIS ONE", description="Platform branding identifier")
    AEGIS_INSTANCE_ID: str = Field(default="aegis-primary-01", description="Unique identifier for this node")
    AEGIS_API_PREFIX: str = Field(default="/api/v1", description="Standard API routing prefix")
    AEGIS_HOST: str = Field(default="127.0.0.1", description="Bind IP address for API service")
    AEGIS_PORT: int = Field(default=8000, description="Bind port for API service")

    # Security & Cryptography
    # D-01: HS256 is an explicit temporary decision for Phase 10.1B; EdDSA/Ed25519 migration is deferred to Phase 10.2.
    AEGIS_SECRET_KEY: SecretStr = Field(
        default=SecretStr("replace-with-a-secure-random-64-character-hex-string-for-dev-0000"),
        description="Master cryptographic secret key (min 64 chars)",
    )
    AEGIS_ALGORITHM: str = Field(default="HS256", description="JWT signing algorithm (temporary HS256 per D-01)")
    AEGIS_ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=30, description="Access token lifespan in minutes")
    AEGIS_REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7, description="Refresh token lifespan in days")
    AEGIS_MAX_SESSIONS_PER_USER: int = Field(
        default=5,
        ge=1,
        description="Default maximum concurrent active sessions per user (D-05)",
    )
    AEGIS_BOOTSTRAP_ADMIN_EMAIL: Optional[str] = Field(
        default=None,
        description="One-time CLI bootstrap Platform Owner email (D-08)",
    )
    AEGIS_BOOTSTRAP_ADMIN_PASSWORD: Optional[SecretStr] = Field(
        default=None,
        description="One-time CLI bootstrap Platform Owner password (D-07/D-08)",
    )

    # CORS & Network Perimeter
    AEGIS_CORS_ORIGINS: List[str] = Field(
        default=["http://localhost:3000", "http://127.0.0.1:3000"],
        description="Allowed web origins for Cross-Origin Resource Sharing",
    )

    # Database Configuration (PostgreSQL with fallback capability)
    POSTGRES_SERVER: str = Field(default="127.0.0.1", description="PostgreSQL host")
    POSTGRES_PORT: int = Field(default=5432, description="PostgreSQL port")
    POSTGRES_DB: str = Field(default="aegis_one_db", description="Database name")
    POSTGRES_USER: str = Field(default="aegis_admin", description="Database user")
    POSTGRES_PASSWORD: Optional[SecretStr] = Field(default=None, description="Database password")
    POSTGRES_POOL_SIZE: int = Field(default=20, ge=1, description="PostgreSQL connection pool size")
    POSTGRES_MAX_OVERFLOW: int = Field(default=10, ge=0, description="PostgreSQL max pool overflow connections")
    DATABASE_URL_OVERRIDE: Optional[str] = Field(
        default=None,
        description="Explicit database connection string override (e.g. for testing)",
    )
    RATE_LIMIT_REDIS_URL: Optional[str] = Field(
        default=None,
        description="Optional Redis URL for distributed sliding-window rate limiting",
    )

    # Logging & Observability
    LOG_LEVEL: str = Field(default="INFO", description="Standard logging level")
    LOG_FORMAT: str = Field(default="json", description="Log format: json | text")

    # Human-in-the-Loop Safety Gate
    AEGIS_REQUIRE_HUMAN_APPROVAL_FOR_REMEDIATION: bool = Field(
        default=True,
        description="Mandatory human authorization requirement for destructive actions",
    )

    @field_validator("AEGIS_SECRET_KEY")
    @classmethod
    def validate_secret_key_length(cls, v: SecretStr) -> SecretStr:
        """Validate secret key meets minimum entropy standards (64 chars per D-01)."""
        if len(v.get_secret_value()) < 64:
            raise ValueError("AEGIS_SECRET_KEY must be at least 64 characters long for cryptographic security.")
        return v

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        """Reject placeholder default secrets in non-development environments."""
        if self.AEGIS_ENV.lower() in {"production", "staging"}:
            secret_val = self.AEGIS_SECRET_KEY.get_secret_value()
            if secret_val.startswith("replace-with-") or len(set(secret_val)) < 16:
                raise ValueError("AEGIS_SECRET_KEY must be replaced with a high-entropy secret in staging/production.")
        return self

    @property
    def database_url(self) -> str:
        """Construct the async database connection URI."""
        if self.DATABASE_URL_OVERRIDE:
            return self.DATABASE_URL_OVERRIDE
        if self.POSTGRES_PASSWORD:
            pwd = self.POSTGRES_PASSWORD.get_secret_value()
            return f"postgresql+asyncpg://{self.POSTGRES_USER}:{pwd}@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        # Development / test fallback using SQLite async driver
        return "sqlite+aiosqlite:///./aegis_one_dev.db"

    def to_safe_dict(self) -> Dict[str, Any]:
        """Export settings dictionary with all sensitive values securely redacted."""
        raw = self.model_dump()
        redacted_keys = {
            "AEGIS_SECRET_KEY",
            "AEGIS_BOOTSTRAP_ADMIN_PASSWORD",
            "POSTGRES_PASSWORD",
            "DATABASE_URL_OVERRIDE",
        }
        for k in redacted_keys:
            if k in raw and raw[k] is not None:
                raw[k] = "[REDACTED]"
        return raw


# Global singleton settings instance
settings = Settings()

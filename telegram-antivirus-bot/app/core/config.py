"""Validated application settings, read from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from app.core.exceptions import ConfigurationError

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# https://core.telegram.org/bots/api#getfile - "bots can download files of up to 20MB".
# https://core.telegram.org/bots/api#using-a-local-bot-api-server - no download limit.
CLOUD_API_DOWNLOAD_LIMIT_MB = 20

IdSet = Annotated[frozenset[int], NoDecode]
NameSet = Annotated[frozenset[str], NoDecode]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True
    )

    # Telegram
    telegram_bot_token: SecretStr | None = None
    telegram_api_base_url: str = "https://api.telegram.org"
    telegram_local_mode: bool = False
    admin_user_ids: IdSet = frozenset()
    allowed_user_ids: IdSet = frozenset()

    # Storage and infrastructure
    database_url: SecretStr = SecretStr(f"sqlite+aiosqlite:///{PROJECT_ROOT / 'data' / 'bot.db'}")
    redis_url: SecretStr | None = None
    quarantine_dir: Path = PROJECT_ROOT / "data" / "quarantine"
    state_dir: Path = PROJECT_ROOT / "data" / "state"
    rules_dir: Path = PROJECT_ROOT / "rules"
    signature_control_dir: Path | None = None

    # ClamAV
    clamav_host: str = "127.0.0.1"
    clamav_port: int = Field(default=3310, ge=1, le=65535)
    clamav_connect_timeout_seconds: float = Field(default=5.0, gt=0)
    signature_max_age_days: int = Field(default=7, ge=1)

    # Scan limits
    max_file_size_mb: int = Field(default=20, ge=1, le=2000)
    max_archive_depth: int = Field(default=3, ge=1, le=10)
    max_archive_entries: int = Field(default=1000, ge=1, le=100_000)
    max_decompressed_size_mb: int = Field(default=200, ge=1, le=10_000)
    max_compression_ratio: int = Field(default=200, ge=10)
    scan_timeout_seconds: int = Field(default=180, ge=10, le=3600)
    yara_timeout_seconds: int = Field(default=60, ge=1)
    analyzer_memory_mb: int = Field(default=1024, ge=256)
    required_engines: NameSet = frozenset({"clamav", "yara"})

    # Load control
    max_concurrent_scans: int = Field(default=2, ge=1, le=64)
    max_queue_size: int = Field(default=50, ge=1)
    max_pending_per_user: int = Field(default=3, ge=1)
    daily_scan_quota: int = Field(default=50, ge=1)
    rate_limit_per_minute: int = Field(default=20, ge=1)

    # Retention
    report_retention_days: int = Field(default=30, ge=1)
    audit_retention_days: int = Field(default=90, ge=1)
    cache_ttl: int = Field(default=86_400, ge=0, description="Seconds; 0 disables the cache")

    # Optional hash reputation (hash only, per-user opt-in)
    optional_reputation_provider: Literal["none", "malwarebazaar", "virustotal"] = "none"
    reputation_api_key: SecretStr | None = None
    reputation_timeout_seconds: float = Field(default=8.0, gt=0)

    # Health API
    health_api_host: str = "127.0.0.1"
    health_api_port: int = Field(default=8080, ge=1, le=65535)
    health_api_token: SecretStr | None = None

    # Logging
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["json", "console"] = "json"

    @field_validator("admin_user_ids", "allowed_user_ids", mode="before")
    @classmethod
    def _parse_ids(cls, value: object) -> object:
        if isinstance(value, str):
            return frozenset(int(part) for part in value.replace(",", " ").split())
        return value

    @field_validator("required_engines", mode="before")
    @classmethod
    def _parse_names(cls, value: object) -> object:
        if isinstance(value, str):
            return frozenset(value.replace(",", " ").split())
        return value

    @field_validator("required_engines")
    @classmethod
    def _check_engines(cls, value: frozenset[str]) -> frozenset[str]:
        unknown = value - {"clamav", "yara"}
        if unknown or not value:
            raise ValueError("REQUIRED_ENGINES must name one or both of: clamav, yara")
        return value

    @field_validator("database_url")
    @classmethod
    def _check_database(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().startswith(
            ("sqlite+aiosqlite://", "postgresql+asyncpg://")
        ):
            raise ValueError("DATABASE_URL must use sqlite+aiosqlite:// or postgresql+asyncpg://")
        return value

    @model_validator(mode="after")
    def _check_consistency(self) -> "Settings":
        if self.optional_reputation_provider != "none" and self.reputation_api_key is None:
            raise ValueError("REPUTATION_API_KEY is required when a reputation provider is set")
        if self.max_decompressed_size_mb < self.max_file_size_mb:
            raise ValueError("MAX_DECOMPRESSED_SIZE_MB must be at least MAX_FILE_SIZE_MB")
        return self

    @property
    def effective_max_file_size(self) -> int:
        """Upload limit in bytes, capped by the Bot API deployment mode."""
        limit = self.max_file_size_mb
        if not self.telegram_local_mode:
            limit = min(limit, CLOUD_API_DOWNLOAD_LIMIT_MB)
        return limit * 1024 * 1024

    @property
    def max_decompressed_bytes(self) -> int:
        return self.max_decompressed_size_mb * 1024 * 1024

    @property
    def reputation_enabled(self) -> bool:
        return self.optional_reputation_provider != "none"

    def require_bot_token(self) -> str:
        if self.telegram_bot_token is None or not self.telegram_bot_token.get_secret_value():
            raise ConfigurationError("TELEGRAM_BOT_TOKEN is not set")
        return self.telegram_bot_token.get_secret_value()


@lru_cache
def get_settings() -> Settings:
    return Settings()

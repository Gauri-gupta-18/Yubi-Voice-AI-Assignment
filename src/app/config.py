"""Application configuration loaded via Pydantic Settings."""

from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BASE_DIR.parent


class Settings(BaseSettings):
    """Typed environment settings for AI VoiceGuard."""

    model_config = SettingsConfigDict(
        env_prefix="VOICEGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AI VoiceGuard"
    app_version: str = "0.1.0"
    environment: str = "development"
    log_level: str = "INFO"

    # Database: SQLite WAL default for local/container demo; PostgreSQL URL supported directly
    database_url: str = Field(
        default=f"sqlite:///{(PROJECT_ROOT / 'data' / 'voiceguard.db').as_posix()}"
    )
    db_echo: bool = False
    sqlite_busy_timeout_ms: int = 5000

    # Policy configuration
    policies_dir: Path = BASE_DIR / "policies"
    default_policy_version: str = "1.0.0"

    # Ingestion & safety boundary limits
    max_turns_per_call: int = Field(default=500, ge=1, le=5000)
    max_events_per_call: int = Field(default=500, ge=1, le=5000)
    max_turn_text_length: int = Field(default=8000, ge=64, le=50000)
    max_batch_size: int = Field(default=5000, ge=1, le=100000)
    batch_commit_chunk_size: int = Field(default=250, ge=1, le=2000)

    # Alerting threshold
    alert_risk_categories: tuple[str, ...] = ("HIGH", "CRITICAL")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()

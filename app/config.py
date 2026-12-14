"""Environment-backed application settings (pydantic-settings / Pydantic v2)."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed configuration; uppercase env var names map one-to-one to these fields."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="forbid",
    )

    DATABASE_URL: str = "postgresql+asyncpg://recon:recon@db:5432/recon"
    TEST_DATABASE_URL: str = "postgresql+asyncpg://recon:recon@db:5432/recon_test"
    WORDLISTS_DIR: Path = Path("/opt/wordlists")
    NUCLEI_TEMPLATES_DIR: Path = Path("/opt/nuclei-templates")
    CHARTS_DIR: Path = Path("/var/lib/recon/charts")
    BATCH_COMMIT_MS: int = 250
    FINDINGS_PAGE_SIZE: int = 50
    CHART_THROTTLE_SECONDS: float = 2.0
    CHART_THROTTLE_FINDINGS: int = 10
    STOP_GRACE_SECONDS: float = 5.0
    MAX_PARALLEL_STEPS: int = 4
    STREAM_READER_LIMIT: int = 1048576
    LOG_LEVEL: str = "INFO"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide cached settings instance."""
    return Settings()

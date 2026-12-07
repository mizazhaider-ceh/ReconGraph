"""Runtime configuration. Everything overridable via env (RECONGRAPH_*)."""
from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RECONGRAPH_", env_file=".env", extra="ignore")

    # SQLite for zero-setup dev; set to a postgresql+psycopg://... URL for production.
    database_url: str = "sqlite:///./recongraph.db"

    # Default confidence floor below which observations are treated as hypotheses.
    hypothesis_threshold: float = 0.5

    # Observations older than this (seconds) are considered stale by the trust engine.
    staleness_seconds: int = 60 * 60 * 24 * 30  # 30 days

    # API
    api_host: str = "127.0.0.1"
    api_port: int = 8077

    # If set, the API/MCP gateway requires this key (simple shared-secret auth for dev).
    api_key: str | None = None

    echo_sql: bool = False


settings = Settings()

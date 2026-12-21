"""Application settings loaded from environment variables with the AGENT_FIREWALL_ prefix."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AGENT_FIREWALL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "sqlite:///./data/agent_firewall.db"

    # Where LangGraph keeps paused workflows. Use postgres in production.
    checkpoint_backend: Literal["sqlite", "postgres", "memory"] = "sqlite"
    checkpoint_sqlite_path: str = "./data/checkpoints.sqlite"
    checkpoint_postgres_url: str | None = None

    # Fernet key (urlsafe base64, 32 bytes). Required in production.
    encryption_key: str | None = None

    # Optional LangChain chat model id, e.g. "openai:gpt-4o-mini".
    # When unset, the risk judge is unavailable and writes fail closed.
    judge_model: str | None = None
    judge_temperature: float = Field(default=0.0, ge=0.0, le=2.0)

    tool_timeout_seconds: float = Field(default=10.0, gt=0.0, le=600.0)
    auto_seed: bool = False
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @model_validator(mode="after")
    def _production_guards(self) -> Settings:
        if self.environment == "production":
            if not self.encryption_key:
                raise ValueError(
                    "AGENT_FIREWALL_ENCRYPTION_KEY is required when AGENT_FIREWALL_ENVIRONMENT=production"
                )
            if self.checkpoint_backend != "postgres":
                raise ValueError(
                    "AGENT_FIREWALL_CHECKPOINT_BACKEND=postgres is required in production so "
                    "pending approvals survive restarts"
                )
            if self.auto_seed:
                raise ValueError("AGENT_FIREWALL_AUTO_SEED must be false in production")
        return self

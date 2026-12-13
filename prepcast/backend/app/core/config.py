"""Application settings, read from the environment (and an optional .env file)."""

from functools import lru_cache
from typing import Annotated

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

DEFAULT_JWT_SECRET = "change-me-in-production-at-least-32-chars"  # noqa: S105  dev placeholder


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "PrepCast"
    environment: str = Field(default="development", description="development | test | production")

    database_url: str = "sqlite+aiosqlite:///./prepcast.db"

    jwt_secret: str = Field(default=DEFAULT_JWT_SECRET, min_length=32)
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    refresh_cookie_name: str = "prepcast_refresh"
    cookie_secure: bool = False

    cors_origins: Annotated[list[str], NoDecode] = [
        "http://localhost:5173",
        "http://localhost:8080",
    ]

    login_rate_limit: int = Field(default=5, description="Failed attempts allowed per window")
    login_rate_window_seconds: int = 300

    demo_password: str = "PrepCast-demo-2026"  # noqa: S105  public demo credential, seed only
    timezone: str = "Africa/Casablanca"
    model_dir: str = "./models_store"
    retention_days: int = 90
    scheduler_enabled: bool = True
    background_jobs: bool = True  # retrain after a cost change, demo replays
    demo_mode: bool = False  # demo clock, demo service days, « Rejouer le service »

    @field_validator("cors_origins", mode="before")
    @classmethod
    def split_origins(cls, value: object) -> object:
        if isinstance(value, str) and not value.startswith("["):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @model_validator(mode="after")
    def refuse_default_secret_in_production(self) -> "Settings":
        if self.environment == "production" and self.jwt_secret == DEFAULT_JWT_SECRET:
            raise ValueError("JWT_SECRET doit être défini en production.")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()

"""Application configuration loaded from environment variables."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Project root: NetMapper/
BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
EXPORTS_DIR = DATA_DIR / "exports"
FRONTEND_DIR = BASE_DIR / "frontend"


class Settings(BaseSettings):
    """Centralized configuration for NetMapper."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "NetMapper"
    APP_VERSION: str = "1.0.2"
    ENVIRONMENT: str = "development"

    SECRET_KEY: str = "netmapper-dev-secret-key-change-in-production-2026"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    DEFAULT_ADMIN_USERNAME: str = "admin"
    DEFAULT_ADMIN_PASSWORD: str = "NetMapperAdmin!2026"

    DATABASE_URL: str = f"sqlite:///{(DATA_DIR / 'netmapper.db').as_posix()}"

    NMAP_PATH: str | None = shutil.which("nmap")
    MAX_CONCURRENT_SCANS: int = 2
    DEFAULT_SCAN_TIMEOUT: int = 300
    CORS_ORIGINS: List[str] = [
        "http://localhost:8085",
        "http://127.0.0.1:8085",
        "http://localhost:8888",
        "http://127.0.0.1:8888",
        "http://localhost:9000",
        "http://127.0.0.1:9000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def resolve_sqlite_url(cls, value: str) -> str:
        """Resolve relative SQLite paths against BASE_DIR so CWD does not matter."""
        if isinstance(value, str) and value.startswith("sqlite:///./"):
            rel_path = value.removeprefix("sqlite:///./")
            abs_path = (BASE_DIR / rel_path).resolve()
            return f"sqlite:///{abs_path.as_posix()}"
        return value


settings = Settings()

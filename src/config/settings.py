"""Central, typed configuration for WIDS AI.

All values are read from environment variables prefixed with ``WIDS_`` or from a
local ``.env`` file (never committed). No secret is hard-coded here.

Paths default to the project tree for code and to a separate data directory for
datasets/PCAPs, because AWID and capture files are large and must not land on the
system drive when avoidable.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]


def _default_data_dir() -> Path:
    """Return the default data directory for the current platform."""
    if os.name == "nt":
        return Path(r"D:\wids-ai-data")
    return PROJECT_ROOT / "data"


class Settings(BaseSettings):
    """Runtime settings for the API, detection engine, agent and capture layer."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        env_prefix="WIDS_",
        extra="ignore",
        case_sensitive=False,
    )

    # --- application ---
    app_name: str = "WIDS AI"
    environment: Literal["dev", "prod"] = "dev"
    log_level: str = "INFO"
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ]
    )

    # --- storage ---
    project_root: Path = PROJECT_ROOT
    data_dir: Path = Field(default_factory=_default_data_dir)

    # --- notifications ---
    telegram_bot_token: SecretStr | None = None
    telegram_chat_id: str | None = None

    # --- LLM ---
    llm_backend: Literal["ollama", "external"] = "ollama"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:1.5b"
    ollama_timeout_seconds: int = Field(default=120, ge=1, le=900)

    external_api_base_url: str | None = None
    external_api_key: SecretStr | None = None
    external_api_model: str | None = None

    # --- detection engine ---
    model_version: str = "0.1.0"
    random_state: int = 42

    # --- capture service (used by the browser control panel) ---
    capture_iface: str = "wlan0"
    capture_channel: int | None = Field(default=None, ge=1, le=196)
    #: Optional token for remote start/stop. When unset, control is loopback-only.
    control_token: SecretStr | None = None

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper = value.upper()
        if upper not in allowed:
            raise ValueError(f"log_level must be one of {sorted(allowed)}")
        return upper

    # --- derived paths (not read from the environment) ---
    @property
    def datasets_dir(self) -> Path:
        return self.data_dir / "datasets"

    @property
    def pcaps_dir(self) -> Path:
        return self.data_dir / "pcaps"

    @property
    def tmp_dir(self) -> Path:
        return self.data_dir / "tmp"

    @property
    def models_dir(self) -> Path:
        return self.project_root / "models"

    @property
    def reports_dir(self) -> Path:
        return self.project_root / "reports"

    @property
    def logs_dir(self) -> Path:
        return self.project_root / "logs"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "wids.db"

    @property
    def sqlite_url(self) -> str:
        """SQLAlchemy URL for the local SQLite database."""
        return f"sqlite:///{self.db_path.as_posix()}"

    def ensure_directories(self) -> None:
        """Create the writable directories the application needs on startup."""
        for path in (
            self.data_dir,
            self.datasets_dir,
            self.pcaps_dir,
            self.tmp_dir,
            self.models_dir,
            self.reports_dir,
            self.logs_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings singleton."""
    return Settings()

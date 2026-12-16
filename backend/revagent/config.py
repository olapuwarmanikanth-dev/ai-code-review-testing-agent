"""Settings from the environment (prefix-free names, .env supported)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True
    )

    revagent_db_url: str = f"sqlite:///{(Path.home() / '.revagent' / 'revagent.db').as_posix()}"
    test_database_url: str | None = None

    # Discovery and context limits
    max_file_bytes: int = 512 * 1024
    max_files: int = 5000
    max_total_bytes: int = 50 * 1024 * 1024
    max_diff_bytes: int = 1024 * 1024
    max_context_chars: int = 60_000
    scan_time_budget_s: float = 300.0

    # Sandbox
    sandbox: Literal["auto", "docker", "local"] = "auto"
    sandbox_image: str = "revagent-runner:latest"
    tool_timeout_s: float = 120.0
    sandbox_memory_mb: int = 1024
    sandbox_cpus: float = 1.0
    sandbox_pids: int = 256

    # AI review
    ai_provider: Literal["off", "mock", "anthropic"] = "mock"
    anthropic_api_key: SecretStr | None = None
    anthropic_model: str = "claude-opus-5-5"
    anthropic_max_tokens: int = 8000
    mock_ai_script: str | None = None  # JSON file of scripted replies for the mock provider

    # API
    api_token: SecretStr | None = None
    allowed_repo_roots: list[Path] = []
    scans_per_hour: int = 30

    # GitHub (off by default)
    github_integration_enabled: bool = False
    github_token: SecretStr | None = None
    github_webhook_secret: SecretStr | None = None

    retention_days: int = 30
    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()

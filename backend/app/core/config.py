from __future__ import annotations
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]

def _default_db_url() -> str:
    return f"sqlite:///{(BACKEND_DIR / 'data' / 'securecodeai.db').as_posix()}"

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # --- Core -------------------------------------------------------------
    app_name: str = "SecureCodeAI"
    app_version: str = "0.1.0"
    environment: str = "development"  # development | production | test
    api_prefix: str = "/api"
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    # --- Persistence ------------------------------------------------------
    database_url: str = _default_db_url()
    storage_dir: Path = BACKEND_DIR / "storage"
    workspace_retention_hours: int = 24

    # --- Authentication ---------------------------------------------------
    secret_key: str = ""  # REQUIRED when ENVIRONMENT=production
    access_token_expire_minutes: int = 60
    bcrypt_rounds: int = 12  # work factor; tests lower it, production keeps >= 12
    admin_email: str = ""
    admin_username: str = "admin"
    admin_password: str = ""
    rate_limit_enabled: bool = True

    # --- Ingestion limits (spec sections 45-46) ---------------------------
    max_upload_mb: int = 25
    max_file_kb: int = 512
    max_scan_files: int = 500
    max_zip_uncompressed_mb: int = 50
    max_zip_entries: int = 3000
    max_zip_ratio: int = 200
    github_max_archive_mb: int = 50
    github_token: str = ""  # optional, only raises the GitHub API rate limit

    # --- Detection --------------------------------------------------------
    semgrep_enabled: str = "auto"  # auto | true | false
    semgrep_config: str = "auto"  # registry config or a local rules directory
    semgrep_timeout_seconds: int = 120

    # --- AI providers (spec section 15) -----------------------------------
    ai_provider_order: str = "ollama,groq,fallback"
    ai_allow_cloud: bool = True
    ai_timeout_seconds: float = 60.0
    ai_max_files: int = 15
    ai_max_chars_per_file: int = 12000
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5-coder:1.5b"
    groq_api_key: str = ""
    groq_base_url: str = "https://api.groq.com/openai/v1"
    groq_model: str = "openai/gpt-oss-20b"

    # --- Derived helpers --------------------------------------------------
    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def ai_provider_order_list(self) -> list[str]:
        return [p.strip().lower() for p in self.ai_provider_order.split(",") if p.strip()]

    @property
    def workspaces_dir(self) -> Path:
        return Path(self.storage_dir) / "workspaces"

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()

settings= get_settings()
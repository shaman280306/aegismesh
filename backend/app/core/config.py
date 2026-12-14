"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_DIR = Path(__file__).resolve().parents[3]
_DEFAULT_DEV_SECRET = "dev-local-ephemeral-secret-key-aegismesh-2026"


def normalize_database_url(url: str) -> str:
    """Normalize postgres:// and postgresql:// URLs (e.g., Neon/Render) to postgresql+psycopg://."""
    cleaned = (url or "").strip()
    if cleaned.startswith("postgres://"):
        return "postgresql+psycopg://" + cleaned[len("postgres://") :]
    if cleaned.startswith("postgresql://"):
        return "postgresql+psycopg://" + cleaned[len("postgresql://") :]
    return cleaned


class Settings(BaseSettings):
    """Runtime settings with safe local SQLite defaults and PostgreSQL cloud readiness."""

    app_name: str = "AegisMesh Control Plane"
    app_env: str = "development"
    debug: bool = True

    database_url: str = f"sqlite:///{(_ROOT_DIR / 'backend' / 'aegismesh_dev.db').as_posix()}"
    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    uvicorn_workers: int = 1
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    frontend_url: str = ""
    cors_origin_regex: str = ""

    aegis_secret_key: str = _DEFAULT_DEV_SECRET
    aegis_key_dir: str = str(_ROOT_DIR / "backend" / "runtime_keys")
    require_auth: bool = False
    auto_seed_demo: bool = True
    rate_limit_capacity: int = 120
    rate_limit_refill_per_sec: float = 20.0

    # Optional OpenAI-compatible / Groq / Ollama Live LLM settings
    groq_api_key: str = ""
    openai_api_key: str = ""
    openai_base_url: str = ""
    ollama_base_url: str = "http://localhost:11434/v1"
    llm_model: str = "llama-3.1-8b-instant"

    model_config = SettingsConfigDict(
        env_file=(str(_ROOT_DIR / ".env"), str(_ROOT_DIR / "backend" / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_db_url(cls, value: str) -> str:
        return normalize_database_url(value)

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() in ("production", "prod")

    @model_validator(mode="after")
    def _validate_production_safety(self) -> "Settings":
        if self.is_production:
            if self.debug:
                raise ValueError("DEBUG must be false when APP_ENV=production")
            if not self.require_auth:
                raise ValueError("REQUIRE_AUTH must be true when APP_ENV=production")
            if self.auto_seed_demo:
                raise ValueError("AUTO_SEED_DEMO must be false when APP_ENV=production")
            if (
                not self.aegis_secret_key
                or self.aegis_secret_key == _DEFAULT_DEV_SECRET
                or len(self.aegis_secret_key) < 32
            ):
                raise ValueError("AEGIS_SECRET_KEY must be an explicit >=32-character secret in production")
            if "*" in [o.strip() for o in self.cors_origins.split(",") if o.strip()]:
                raise ValueError("Wildcard '*' CORS origin is forbidden with credentials in production")
            if self.cors_origin_regex and (
                "*" in self.cors_origin_regex or "vercel.app" in self.cors_origin_regex.lower()
            ):
                raise ValueError("Broad wildcard CORS_ORIGIN_REGEX is forbidden in production; configure FRONTEND_URL")
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        origins = [o.strip().rstrip("/") for o in self.cors_origins.split(",") if o.strip()]
        if self.frontend_url.strip():
            fe = self.frontend_url.strip().rstrip("/")
            if fe not in origins:
                origins.append(fe)
        return origins


@lru_cache
def get_settings() -> Settings:
    return Settings()

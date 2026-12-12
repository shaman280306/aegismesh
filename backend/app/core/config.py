"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Runtime settings with safe local SQLite defaults."""

    app_name: str = "AegisMesh Control Plane"
    app_env: str = "development"
    debug: bool = True

    database_url: str = f"sqlite:///{(_ROOT_DIR / 'backend' / 'aegismesh_dev.db').as_posix()}"
    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    uvicorn_workers: int = 1
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    aegis_secret_key: str = "dev-local-ephemeral-secret-key-aegismesh-2026"
    aegis_key_dir: str = str(_ROOT_DIR / "backend" / "runtime_keys")
    require_auth: bool = False
    rate_limit_capacity: int = 120
    rate_limit_refill_per_sec: float = 20.0

    model_config = SettingsConfigDict(
        env_file=(str(_ROOT_DIR / ".env"), str(_ROOT_DIR / "backend" / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()

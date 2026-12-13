"""Isolated test fixtures using per-test temporary SQLite databases."""

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_REPO_ROOT = _BACKEND_DIR.parent
for p in (str(_BACKEND_DIR), str(_REPO_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.core.config import get_settings
from app.core.rate_limit import get_rate_limiter
from app.core.telemetry import get_telemetry
from app.database.base import Base
from app.database.session import get_engine, get_session_factory, reset_engine
from app.delegation.service import clear_nonce_cache
from app.execution.service import get_sandbox_store
from app.main import create_app
from app.mcp.transport import get_correlation_guard


@pytest.fixture()
def isolated_env(tmp_path: Path):
    db_file = tmp_path / "test_aegismesh.db"
    key_dir = tmp_path / "runtime_keys"
    key_dir.mkdir(parents=True, exist_ok=True)

    os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    os.environ["AEGIS_KEY_DIR"] = str(key_dir)
    get_settings.cache_clear()
    reset_engine()
    clear_nonce_cache()
    get_sandbox_store().reset()
    get_rate_limiter().reset(capacity=500, refill_per_sec=100.0)
    get_telemetry().reset()
    get_correlation_guard().reset()

    import app.database.models  # noqa: F401

    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    yield
    reset_engine()
    get_settings.cache_clear()
    clear_nonce_cache()


@pytest.fixture()
def db_session(isolated_env):
    SessionLocal = get_session_factory()
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def client(isolated_env):
    app = create_app()
    with TestClient(app) as tc:
        yield tc


@pytest.fixture()
def demo_workspace(client: TestClient) -> dict:
    resp = client.post("/api/v1/auth/bootstrap", json={})
    assert resp.status_code == 200
    return resp.json()

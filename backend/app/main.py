"""FastAPI application factory for AegisMesh Control Plane."""

from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import inspect
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.exceptions import AegisMeshError
from app.core.logging import configure_logging, get_logger
from app.core.rate_limit import RateLimitMiddleware
from app.database.base import Base
from app.database.session import get_engine, get_session_factory
from app.organizations.service import OrganizationService

configure_logging()
logger = get_logger("main")


def initialize_database_and_seed() -> None:
    """Idempotently initialize schema (Alembic head or create_all) and seed default demo workspace."""
    import app.database.models  # noqa: F401

    settings = get_settings()
    engine = get_engine()

    # Check if alembic_version already exists; run Alembic upgrade head in cloud/fresh DBs cleanly
    backend_dir = Path(__file__).resolve().parents[1]
    alembic_ini = backend_dir / "alembic.ini"
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())

    if alembic_ini.exists() and (not existing_tables or "alembic_version" in existing_tables):
        try:
            cfg = AlembicConfig(str(alembic_ini))
            cfg.set_main_option("script_location", str(backend_dir / "alembic"))
            cfg.set_main_option("sqlalchemy.url", settings.database_url)
            command.upgrade(cfg, "head")
        except Exception as exc:
            logger.warning(f"Alembic startup upgrade skipped ({exc}); falling back to create_all")
            Base.metadata.create_all(bind=engine)
    else:
        Base.metadata.create_all(bind=engine)

    if settings.auto_seed_demo:
        db = get_session_factory()()
        try:
            OrganizationService.bootstrap_demo_workspace(db=db)
        finally:
            db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    initialize_database_and_seed()
    logger.info("AegisMesh Control Plane initialized")
    yield
    logger.info("AegisMesh Control Plane shutting down")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.3.0",
        description="Effect-Centric Delegation Assurance Control Plane for Multi-Agent AI Workflows",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_origin_regex=settings.cors_origin_regex or None,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "X-Aegis-API-Key",
            "X-Aegis-Organization-Id",
            "X-Aegis-Agent-Id",
            "X-Aegis-Task-Id",
            "X-Aegis-Capability-Token",
            "X-Aegis-Request-Id",
            "X-Aegis-Timeout-Ms",
            "Mcp-Session-Id",
        ],
    )
    app.add_middleware(RateLimitMiddleware)

    class SecurityHeadersMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            response = await call_next(request)
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
            response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            if request.url.path.startswith("/api/"):
                response.headers.setdefault("Cache-Control", "no-store")
            if settings.is_production:
                response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            return response

    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(AegisMeshError)
    async def aegismesh_error_handler(_request: Request, exc: AegisMeshError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.code, "detail": exc.message},
        )

    app.include_router(api_router, prefix="/api/v1")
    return app


app = create_app()

"""FastAPI application factory for AegisMesh Control Plane."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.exceptions import AegisMeshError
from app.core.logging import configure_logging, get_logger
from app.core.rate_limit import RateLimitMiddleware
from app.database.base import Base
from app.database.session import get_engine

configure_logging()
logger = get_logger("main")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    import app.database.models  # noqa: F401

    Base.metadata.create_all(bind=get_engine())
    logger.info("AegisMesh Control Plane initialized")
    yield
    logger.info("AegisMesh Control Plane shutting down")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Effect-Centric Delegation Assurance Control Plane for Multi-Agent AI Workflows",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(RateLimitMiddleware)

    @app.exception_handler(AegisMeshError)
    async def aegismesh_error_handler(_request: Request, exc: AegisMeshError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.code, "detail": exc.message},
        )

    app.include_router(api_router, prefix="/api/v1")
    return app


app = create_app()

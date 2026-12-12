"""Health check endpoint."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.models import Policy
from app.database.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    db_status = "connected"
    active_policy_version = None
    try:
        db.execute(text("SELECT 1"))
        latest_policy = (
            db.query(Policy)
            .filter(Policy.is_active.is_(True))
            .order_by(Policy.version.desc())
            .first()
        )
        if latest_policy:
            active_policy_version = f"{latest_policy.name}:v{latest_policy.version}"
    except Exception:
        db_status = "error"

    chain_status = "not_initialized"
    try:
        from app.audit.service import HashChainService

        chain_report = HashChainService.verify_all_chains(db)
        chain_status = "VALID" if chain_report["valid"] else "TAMPERED"
    except Exception:
        chain_status = "not_initialized"

    return {
        "status": "ok" if db_status == "connected" else "degraded",
        "service": settings.app_name,
        "environment": settings.app_env,
        "database": db_status,
        "active_policy_version": active_policy_version,
        "audit_chain_integrity": chain_status,
    }

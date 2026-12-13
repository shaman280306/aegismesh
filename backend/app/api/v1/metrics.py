"""Prometheus /metrics exposition and OpenTelemetry trace span summary endpoints."""

from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.core.telemetry import get_telemetry
from app.database.models import PolicyDecision
from app.database.session import get_db

router = APIRouter(tags=["telemetry"])


@router.get("/metrics")
def prometheus_metrics(db: Session = Depends(get_db)):
    allow_cnt = db.query(PolicyDecision).filter(PolicyDecision.decision == "ALLOW").count()
    deny_cnt = db.query(PolicyDecision).filter(PolicyDecision.decision == "DENY").count()
    app_cnt = db.query(PolicyDecision).filter(PolicyDecision.decision == "REQUIRE_APPROVAL").count()
    chain_ok = HashChainService.verify_all_chains(db)["valid"]
    body = get_telemetry().render_prometheus(
        audit_chain_valid=chain_ok,
        db_counts={"ALLOW": allow_cnt, "DENY": deny_cnt, "REQUIRE_APPROVAL": app_cnt},
    )
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4; charset=utf-8")


@router.get("/metrics/telemetry")
def telemetry_summary() -> dict[str, Any]:
    return get_telemetry().get_summary()

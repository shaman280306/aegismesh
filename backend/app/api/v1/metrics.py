"""Prometheus /metrics exposition and OpenTelemetry trace span summary endpoints."""

from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.core.authz import CurrentActor, get_current_actor
from app.core.config import get_settings
from app.core.telemetry import get_telemetry
from app.database.models import PolicyDecision
from app.database.session import get_db

router = APIRouter(tags=["telemetry"])


@router.get("/metrics")
def prometheus_metrics(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    scoped_org: str | None = None
    if actor.authenticated_via_jwt or actor.auth_type == "api_key" or get_settings().require_auth:
        scoped_org = actor.organization_id or None

    def _count_decision(kind: str) -> int:
        q = db.query(PolicyDecision).filter(PolicyDecision.decision == kind)
        if scoped_org:
            q = q.filter(PolicyDecision.organization_id == scoped_org)
        return q.count()

    allow_cnt = _count_decision("ALLOW")
    deny_cnt = _count_decision("DENY")
    app_cnt = _count_decision("REQUIRE_APPROVAL")
    chain_ok = HashChainService.verify_all_chains(db, organization_id=scoped_org)["valid"]
    body = get_telemetry().render_prometheus(
        audit_chain_valid=chain_ok,
        db_counts={"ALLOW": allow_cnt, "DENY": deny_cnt, "REQUIRE_APPROVAL": app_cnt},
    )
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4; charset=utf-8")


@router.get("/metrics/telemetry")
def telemetry_summary(_actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    return get_telemetry().get_summary()

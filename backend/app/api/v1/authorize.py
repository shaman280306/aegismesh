"""Standalone deterministic policy authorization gateway endpoint."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.authorization.service import AuthorizationService
from app.core.authz import CurrentActor, require_scope
from app.core.exceptions import TenantIsolationError
from app.database.models import PolicyDecision
from app.database.session import get_db

router = APIRouter(prefix="/authorize", tags=["authorize"])


class AuthorizeRequest(BaseModel):
    organization_id: str
    task_id: str
    agent_id: str
    action: str
    resource: str
    capability_id: str | None = None
    consume_nonce: bool = False


@router.post("")
def authorize_action(
    body: AuthorizeRequest,
    actor: CurrentActor = Depends(require_scope("authorize:eval")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.auth_type == "api_key" and actor.organization_id != body.organization_id:
        raise TenantIsolationError("Cross-tenant authorization check denied")
    decision_rec, result = AuthorizationService.authorize(
        db=db,
        organization_id=body.organization_id,
        task_id=body.task_id,
        agent_id=body.agent_id,
        action=body.action,
        resource=body.resource,
        capability_id=body.capability_id,
        consume_nonce=body.consume_nonce,
    )
    return {
        "decision_id": decision_rec.id if decision_rec else None,
        "decision": result.decision,
        "reason_code": result.reason_code,
        "reason_detail": result.reason_detail,
        "violated_rules": result.violated_rules,
        "capability_id": result.capability_id,
        "delegation_id": result.delegation_id,
        "provenance_summary": result.provenance_summary,
        "latency_ms": result.latency_ms,
        "record_hash": decision_rec.record_hash if decision_rec else None,
    }


@router.get("/decisions")
def list_decisions(
    organization_id: str = Query(...),
    decision: str | None = Query(default=None),
    reason_code: str | None = Query(default=None),
    task_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    query = db.query(PolicyDecision).filter(PolicyDecision.organization_id == organization_id)
    if decision:
        query = query.filter(PolicyDecision.decision == decision.upper())
    if reason_code:
        query = query.filter(PolicyDecision.reason_code.contains(reason_code))
    if task_id:
        query = query.filter(PolicyDecision.task_id == task_id)
    rows = query.order_by(PolicyDecision.created_at.desc()).limit(200).all()
    return [
        {
            "id": r.id,
            "task_id": r.task_id,
            "principal_agent_id": r.principal_agent_id,
            "capability_id": r.capability_id,
            "action": r.action,
            "resource": r.resource,
            "provenance_summary": r.provenance_summary,
            "decision": r.decision,
            "reason_code": r.reason_code,
            "reason_detail": r.reason_detail,
            "latency_ms": r.latency_ms,
            "prev_hash": r.prev_hash,
            "record_hash": r.record_hash,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]

"""Append-only audit ledger search and SHA-256 hash chain verification."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.core.authz import CurrentActor, assert_org_access, get_current_actor
from app.core.config import get_settings
from app.database.models import EffectRecord, ExecutionEvent, PolicyDecision, ProvenanceEvent
from app.database.session import get_db

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def query_audit_ledger(
    organization_id: str = Query(...),
    task_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    dec_q = db.query(PolicyDecision).filter(PolicyDecision.organization_id == organization_id)
    exec_q = db.query(ExecutionEvent).filter(ExecutionEvent.organization_id == organization_id)
    eff_q = db.query(EffectRecord).filter(EffectRecord.organization_id == organization_id)
    prov_q = db.query(ProvenanceEvent).filter(ProvenanceEvent.organization_id == organization_id)

    if task_id:
        dec_q = dec_q.filter(PolicyDecision.task_id == task_id)
        exec_q = exec_q.filter(ExecutionEvent.task_id == task_id)
        prov_q = prov_q.filter(ProvenanceEvent.task_id == task_id)
        exec_ids = [r[0] for r in exec_q.with_entities(ExecutionEvent.id).all()]
        eff_q = eff_q.filter(EffectRecord.execution_event_id.in_(exec_ids or ["_none_"]))

    decisions = dec_q.order_by(PolicyDecision.created_at.desc()).limit(limit).all()
    executions = exec_q.order_by(ExecutionEvent.created_at.desc()).limit(limit).all()
    effects = eff_q.order_by(EffectRecord.created_at.desc()).limit(limit).all()
    provenance = prov_q.order_by(ProvenanceEvent.created_at.desc()).limit(limit).all()

    return {
        "decisions": [
            {
                "id": d.id,
                "task_id": d.task_id,
                "principal_agent_id": d.principal_agent_id,
                "action": d.action,
                "resource": d.resource,
                "decision": d.decision,
                "reason_code": d.reason_code,
                "reason_detail": d.reason_detail,
                "latency_ms": d.latency_ms,
                "prev_hash": d.prev_hash,
                "record_hash": d.record_hash,
                "created_at": d.created_at.isoformat(),
            }
            for d in decisions
        ],
        "executions": [
            {
                "id": ex.id,
                "task_id": ex.task_id,
                "agent_id": ex.agent_id,
                "decision_id": ex.decision_id,
                "action": ex.action,
                "resource": ex.resource,
                "execution_status": ex.execution_status,
                "prev_hash": ex.prev_hash,
                "record_hash": ex.record_hash,
                "created_at": ex.created_at.isoformat(),
            }
            for ex in executions
        ],
        "effects": [
            {
                "id": ef.id,
                "execution_event_id": ef.execution_event_id,
                "resource_uri": ef.resource_uri,
                "before_state_hash": ef.before_state_hash,
                "after_state_hash": ef.after_state_hash,
                "state_mutated": ef.state_mutated,
                "state_diff_summary": ef.state_diff_summary,
                "verified_by": ef.verified_by,
                "prev_hash": ef.prev_hash,
                "record_hash": ef.record_hash,
                "created_at": ef.created_at.isoformat(),
            }
            for ef in effects
        ],
        "provenance": [
            {
                "id": p.id,
                "task_id": p.task_id,
                "source_type": p.source_type,
                "source_id": p.source_id,
                "destination_agent_id": p.destination_agent_id,
                "edge_type": p.edge_type,
                "integrity_label": p.integrity_label,
                "prev_hash": p.prev_hash,
                "record_hash": p.record_hash,
                "created_at": p.created_at.isoformat(),
            }
            for p in provenance
        ],
    }


@router.get("/verify-integrity")
def verify_audit_integrity(
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target_org = organization_id
    if target_org is not None:
        target_org = assert_org_access(actor, target_org)
    elif actor.authenticated_via_jwt or actor.auth_type == "api_key" or get_settings().require_auth:
        target_org = actor.organization_id
    return HashChainService.verify_all_chains(db, organization_id=target_org)

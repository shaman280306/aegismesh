"""Guarded tool execution endpoint."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_scope
from app.database.session import get_db
from app.execution.service import ExecutionService

router = APIRouter(prefix="/executions", tags=["executions"])


class ExecuteActionRequest(BaseModel):
    organization_id: str
    task_id: str
    agent_id: str
    action: str
    resource: str
    request_payload: dict[str, Any] = Field(default_factory=dict)
    capability_id: str | None = None
    consume_nonce: bool = True


@router.post("")
def execute_action(
    body: ExecuteActionRequest,
    actor: CurrentActor = Depends(require_scope("authorize:eval")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    out = ExecutionService.execute_guarded_action(
        db=db,
        organization_id=body.organization_id,
        task_id=body.task_id,
        agent_id=body.agent_id,
        action=body.action,
        resource=body.resource,
        request_payload=body.request_payload,
        capability_id=body.capability_id,
        consume_nonce=body.consume_nonce,
    )
    ex = out["execution"]
    dec = out["decision"]
    eff = out["effect"]
    return {
        "execution": (
            {
                "id": ex.id,
                "task_id": ex.task_id,
                "agent_id": ex.agent_id,
                "decision_id": ex.decision_id,
                "action": ex.action,
                "resource": ex.resource,
                "execution_status": ex.execution_status,
                "record_hash": ex.record_hash,
                "created_at": ex.created_at.isoformat(),
            }
            if ex is not None
            else None
        ),
        "decision": (
            {
                "id": dec.id,
                "decision": dec.decision,
                "reason_code": dec.reason_code,
                "reason_detail": dec.reason_detail,
                "latency_ms": dec.latency_ms,
                "record_hash": dec.record_hash,
            }
            if hasattr(dec, "id")
            else dec
        ),
        "effect": (
            {
                "id": eff.id,
                "resource_uri": eff.resource_uri,
                "before_state_hash": eff.before_state_hash,
                "after_state_hash": eff.after_state_hash,
                "state_mutated": eff.state_mutated,
                "state_diff_summary": eff.state_diff_summary,
                "verified_by": eff.verified_by,
                "record_hash": eff.record_hash,
            }
            if hasattr(eff, "id")
            else eff
        ),
        "tool_output": out["tool_output"],
        "approval_request": out.get("approval_request"),
    }


@router.get("")
def list_executions(
    organization_id: str = Query(...),
    task_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    rows = ExecutionService.list_executions(db, organization_id, task_id=task_id)
    return [
        {
            "id": r.id,
            "task_id": r.task_id,
            "agent_id": r.agent_id,
            "decision_id": r.decision_id,
            "action": r.action,
            "resource": r.resource,
            "execution_status": r.execution_status,
            "prev_hash": r.prev_hash,
            "record_hash": r.record_hash,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]

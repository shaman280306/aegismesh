"""Effect verification endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.core.exceptions import ResourceNotFoundError, TenantIsolationError
from app.database.models import ExecutionEvent
from app.database.session import get_db
from app.effects.service import EffectService

router = APIRouter(prefix="/effects", tags=["effects"])


class RecordEffectRequest(BaseModel):
    organization_id: str
    execution_event_id: str
    resource_uri: str
    before_state_hash: str
    after_state_hash: str
    state_diff_summary: dict[str, Any] = Field(default_factory=dict)
    verified_by: str = "SANDBOX_STATE_VERIFIER"


def _serialize_effect(e: Any) -> dict[str, Any]:
    return {
        "id": e.id,
        "organization_id": e.organization_id,
        "execution_event_id": e.execution_event_id,
        "resource_uri": e.resource_uri,
        "before_state_hash": e.before_state_hash,
        "after_state_hash": e.after_state_hash,
        "state_mutated": e.state_mutated,
        "state_diff_summary": e.state_diff_summary,
        "verified_by": e.verified_by,
        "prev_hash": e.prev_hash,
        "record_hash": e.record_hash,
        "created_at": e.created_at.isoformat(),
    }


@router.post("")
def record_effect(
    body: RecordEffectRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    ex = db.query(ExecutionEvent).filter(ExecutionEvent.id == body.execution_event_id).first()
    if not ex:
        raise ResourceNotFoundError(f"ExecutionEvent {body.execution_event_id} not found")
    if ex.organization_id != body.organization_id:
        raise TenantIsolationError("Cross-tenant effect recording denied")
    rec = EffectService.record_effect(
        db=db,
        organization_id=body.organization_id,
        execution_event_id=body.execution_event_id,
        resource_uri=body.resource_uri,
        before_state_hash=body.before_state_hash,
        after_state_hash=body.after_state_hash,
        state_diff_summary=body.state_diff_summary,
        verified_by=body.verified_by,
    )
    return _serialize_effect(rec)


@router.get("")
def list_effects(
    organization_id: str = Query(...),
    task_id: str | None = Query(default=None),
    resource_uri: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    rows = EffectService.list_effects(db, organization_id, task_id=task_id, resource_uri=resource_uri)
    return [_serialize_effect(r) for r in rows]

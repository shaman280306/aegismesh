"""DEAG provenance event recording and React Flow graph endpoint."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.database.session import get_db
from app.provenance.service import ProvenanceService
from app.tasks.service import TaskService

router = APIRouter(prefix="/provenance", tags=["provenance"])


class RecordProvenanceRequest(BaseModel):
    organization_id: str
    task_id: str
    source_type: str
    source_id: str
    destination_agent_id: str
    edge_type: str
    integrity_label: str
    payload: Any = None


@router.post("")
def record_provenance(
    body: RecordProvenanceRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    TaskService.get_task(db, body.organization_id, body.task_id)
    ev = ProvenanceService.record_event(
        db=db,
        organization_id=body.organization_id,
        task_id=body.task_id,
        source_type=body.source_type,
        source_id=body.source_id,
        destination_agent_id=body.destination_agent_id,
        edge_type=body.edge_type,
        integrity_label=body.integrity_label,
        payload=body.payload,
    )
    return {
        "id": ev.id,
        "task_id": ev.task_id,
        "source_type": ev.source_type,
        "source_id": ev.source_id,
        "destination_agent_id": ev.destination_agent_id,
        "edge_type": ev.edge_type,
        "integrity_label": ev.integrity_label,
        "payload_hash": ev.payload_hash,
        "record_hash": ev.record_hash,
        "created_at": ev.created_at.isoformat(),
    }


@router.get("/{task_id}")
def get_provenance_graph(
    task_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    return ProvenanceService.get_task_deag_graph(db, organization_id, task_id)

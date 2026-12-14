"""Time-travel forensic timeline and What-If counterfactual replay endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.database.session import get_db
from app.forensics.service import ForensicService

router = APIRouter(prefix="/forensics", tags=["forensics"])


class WhatIfReplayRequest(BaseModel):
    organization_id: str
    candidate_policy_id: str | None = None
    candidate_policy_definition: dict[str, Any] | None = None


@router.get("/tasks/{task_id}/timeline")
def get_task_timeline(
    task_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    return ForensicService.get_task_timeline(db, organization_id, task_id)


@router.post("/tasks/{task_id}/replay-what-if")
def replay_what_if(
    task_id: str,
    body: WhatIfReplayRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    return ForensicService.replay_what_if(
        db=db,
        organization_id=body.organization_id,
        task_id=task_id,
        candidate_policy_id=body.candidate_policy_id,
        candidate_policy_definition=body.candidate_policy_definition,
    )

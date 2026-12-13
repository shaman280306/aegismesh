"""Time-travel forensic timeline and What-If counterfactual replay endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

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
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return ForensicService.get_task_timeline(db, organization_id, task_id)


@router.post("/tasks/{task_id}/replay-what-if")
def replay_what_if(
    task_id: str,
    body: WhatIfReplayRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return ForensicService.replay_what_if(
        db=db,
        organization_id=body.organization_id,
        task_id=task_id,
        candidate_policy_id=body.candidate_policy_id,
        candidate_policy_definition=body.candidate_policy_definition,
    )

"""Task lifecycle endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.database.session import get_db
from app.tasks.service import TaskService

router = APIRouter(prefix="/tasks", tags=["tasks"])


class CreateTaskRequest(BaseModel):
    organization_id: str
    owner_user_id: str
    title: str
    purpose: str


def _serialize_task(t: Any) -> dict[str, Any]:
    return {
        "id": t.id,
        "organization_id": t.organization_id,
        "owner_user_id": t.owner_user_id,
        "title": t.title,
        "purpose": t.purpose,
        "status": t.status,
        "created_at": t.created_at.isoformat(),
    }


@router.post("")
def create_task(
    body: CreateTaskRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    task = TaskService.create_task(
        db=db,
        organization_id=body.organization_id,
        owner_user_id=body.owner_user_id,
        title=body.title,
        purpose=body.purpose,
    )
    return _serialize_task(task)


@router.get("")
def list_tasks(
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    return [_serialize_task(t) for t in TaskService.list_tasks(db, organization_id)]


@router.get("/{task_id}")
def get_task(
    task_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    return _serialize_task(TaskService.get_task(db, organization_id, task_id))

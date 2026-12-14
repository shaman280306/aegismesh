"""Human-in-the-Loop (HITL) approval queue and override endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.approvals.service import ApprovalService
from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.database.session import get_db

router = APIRouter(prefix="/approvals", tags=["approvals"])


class ResolveApprovalRequest(BaseModel):
    organization_id: str
    reviewer_user_id: str | None = None
    decision: str  # APPROVE | REJECT
    reviewer_note: str = ""


@router.get("")
def list_approvals(
    organization_id: str = Query(...),
    status: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    return ApprovalService.list_approvals(db, organization_id, status=status)


@router.post("/{approval_id}/resolve")
def resolve_approval(
    approval_id: str,
    body: ResolveApprovalRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    reviewer_id = actor.user_id if actor.authenticated_via_jwt else (body.reviewer_user_id or actor.user_id)
    return ApprovalService.resolve_approval(
        db=db,
        organization_id=body.organization_id,
        approval_id=approval_id,
        reviewer_user_id=reviewer_id,
        decision=body.decision,
        reviewer_note=body.reviewer_note,
    )

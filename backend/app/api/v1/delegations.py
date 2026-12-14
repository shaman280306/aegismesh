"""Delegation chain and capability attenuation endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.database.session import get_db
from app.delegation.service import DelegationService

router = APIRouter(prefix="/delegations", tags=["delegations"])


class CreateDelegationRequest(BaseModel):
    organization_id: str
    task_id: str
    parent_agent_id: str
    child_agent_id: str
    allowed_actions: list[str]
    allowed_resources: list[str]
    ttl_seconds: int = Field(default=900, ge=1, le=86400)
    max_uses: int = Field(default=5, ge=1, le=1000)
    parent_delegation_id: str | None = None
    parent_capability_id: str | None = None


def _serialize_delegation_pair(d: Any, cap: Any) -> dict[str, Any]:
    return {
        "delegation": {
            "id": d.id,
            "organization_id": d.organization_id,
            "task_id": d.task_id,
            "parent_agent_id": d.parent_agent_id,
            "child_agent_id": d.child_agent_id,
            "parent_delegation_id": d.parent_delegation_id,
            "status": d.status,
            "rejection_reason": d.rejection_reason,
            "created_at": d.created_at.isoformat(),
        },
        "capability": (
            {
                "id": cap.id,
                "delegation_id": cap.delegation_id,
                "task_id": cap.task_id,
                "issuer_agent_id": cap.issuer_agent_id,
                "subject_agent_id": cap.subject_agent_id,
                "allowed_actions": cap.allowed_actions,
                "allowed_resources": cap.allowed_resources,
                "max_uses": cap.max_uses,
                "uses_count": cap.uses_count,
                "nonce": cap.nonce,
                "expires_at": cap.expires_at.isoformat(),
                "signature_b64": cap.signature_b64,
                "is_revoked": cap.is_revoked,
            }
            if cap
            else None
        ),
    }


@router.post("")
def create_delegation(
    body: CreateDelegationRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    delegation, cap = DelegationService.create_delegation(
        db=db,
        organization_id=body.organization_id,
        task_id=body.task_id,
        parent_agent_id=body.parent_agent_id,
        child_agent_id=body.child_agent_id,
        allowed_actions=body.allowed_actions,
        allowed_resources=body.allowed_resources,
        ttl_seconds=body.ttl_seconds,
        max_uses=body.max_uses,
        parent_delegation_id=body.parent_delegation_id,
        parent_capability_id=body.parent_capability_id,
    )
    return _serialize_delegation_pair(delegation, cap)


@router.get("")
def list_delegations(
    organization_id: str = Query(...),
    task_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    pairs = DelegationService.list_delegations(db, organization_id, task_id=task_id)
    return [_serialize_delegation_pair(p["delegation"], p["capability"]) for p in pairs]

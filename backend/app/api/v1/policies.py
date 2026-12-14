"""Policy versioning and live dry-run simulation endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.database.session import get_db
from app.policies.service import PolicyService

router = APIRouter(prefix="/policies", tags=["policies"])


class CreatePolicyRequest(BaseModel):
    organization_id: str
    name: str
    policy_definition: dict[str, Any] = Field(default_factory=dict)
    activate: bool = True


class SimulatePolicyRequest(BaseModel):
    organization_id: str
    task_id: str
    agent_id: str
    action: str
    resource: str
    capability_id: str | None = None
    policy_definition: dict[str, Any] | None = None


def _serialize_policy(p: Any) -> dict[str, Any]:
    return {
        "id": p.id,
        "organization_id": p.organization_id,
        "name": p.name,
        "version": p.version,
        "is_active": p.is_active,
        "policy_definition": p.policy_definition,
        "created_at": p.created_at.isoformat(),
    }


@router.post("")
def create_policy(
    body: CreatePolicyRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    p = PolicyService.create_policy_version(
        db=db,
        organization_id=body.organization_id,
        name=body.name,
        policy_definition=body.policy_definition,
        activate=body.activate,
    )
    return _serialize_policy(p)


@router.get("")
def list_policies(
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    return [_serialize_policy(p) for p in PolicyService.list_policies(db, organization_id)]


@router.post("/{policy_id}/activate")
def activate_policy(
    policy_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    return _serialize_policy(PolicyService.activate_policy(db, organization_id, policy_id))


@router.post("/simulate")
def simulate_policy(
    body: SimulatePolicyRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    return PolicyService.simulate_policy(
        db=db,
        organization_id=body.organization_id,
        task_id=body.task_id,
        agent_id=body.agent_id,
        action=body.action,
        resource=body.resource,
        capability_id=body.capability_id,
        override_policy_definition=body.policy_definition,
    )

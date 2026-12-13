"""Agent registration, inventory, capabilities, and revocation endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, require_role, require_scope
from app.core.exceptions import TenantIsolationError
from app.database.models import Capability
from app.database.session import get_db
from app.identity.service import IdentityService

router = APIRouter(prefix="/agents", tags=["agents"])


class RegisterAgentRequest(BaseModel):
    organization_id: str
    name: str
    role_type: str = Field(default="CUSTOM")
    identity_uri: str
    public_key_pem: str | None = None
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class RevokeAgentRequest(BaseModel):
    organization_id: str
    reason: str = "Administrative containment revocation"


def _serialize_agent(agent: Any) -> dict[str, Any]:
    return {
        "id": agent.id,
        "organization_id": agent.organization_id,
        "name": agent.name,
        "role_type": agent.role_type,
        "identity_uri": agent.identity_uri,
        "public_key_pem": agent.public_key_pem,
        "key_algorithm": agent.key_algorithm,
        "status": agent.status,
        "metadata_json": agent.metadata_json,
        "created_at": agent.created_at.isoformat(),
    }


@router.post("")
def register_agent(
    body: RegisterAgentRequest,
    actor: CurrentActor = Depends(require_scope("agents:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if (actor.authenticated_via_jwt or actor.auth_type == "api_key") and actor.organization_id != body.organization_id:
        raise TenantIsolationError("Cross-tenant agent registration denied")
    agent, priv_pem = IdentityService.register_agent(
        db=db,
        organization_id=body.organization_id,
        name=body.name,
        role_type=body.role_type,
        identity_uri=body.identity_uri,
        public_key_pem=body.public_key_pem,
        metadata_json=body.metadata_json,
    )
    out = _serialize_agent(agent)
    out["private_key_generated"] = priv_pem is not None
    return out


@router.get("")
def list_agents(organization_id: str = Query(...), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    agents = IdentityService.list_agents(db, organization_id)
    return [_serialize_agent(a) for a in agents]


@router.get("/{agent_id}")
def get_agent(agent_id: str, organization_id: str = Query(...), db: Session = Depends(get_db)) -> dict[str, Any]:
    agent = IdentityService.get_agent(db, organization_id, agent_id)
    caps = (
        db.query(Capability)
        .filter(Capability.organization_id == organization_id, Capability.subject_agent_id == agent.id)
        .order_by(Capability.created_at.desc())
        .all()
    )
    out = _serialize_agent(agent)
    out["key_versions"] = IdentityService.list_key_versions(db, organization_id, agent.id)
    out["capabilities"] = [
        {
            "id": c.id,
            "task_id": c.task_id,
            "delegation_id": c.delegation_id,
            "issuer_agent_id": c.issuer_agent_id,
            "allowed_actions": c.allowed_actions,
            "allowed_resources": c.allowed_resources,
            "max_uses": c.max_uses,
            "uses_count": c.uses_count,
            "expires_at": c.expires_at.isoformat(),
            "is_revoked": c.is_revoked,
        }
        for c in caps
    ]
    return out


@router.post("/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    body: RevokeAgentRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.authenticated_via_jwt and actor.organization_id != body.organization_id:
        raise TenantIsolationError("Cross-tenant agent revocation denied")
    agent = IdentityService.revoke_agent(db, body.organization_id, agent_id, reason=body.reason)
    return _serialize_agent(agent)


@router.post("/{agent_id}/quarantine")
def quarantine_agent(
    agent_id: str,
    body: RevokeAgentRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.authenticated_via_jwt and actor.organization_id != body.organization_id:
        raise TenantIsolationError("Cross-tenant agent quarantine denied")
    agent = IdentityService.quarantine_agent(db, body.organization_id, agent_id, reason=body.reason)
    return _serialize_agent(agent)


@router.post("/{agent_id}/restore")
def restore_agent(
    agent_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.authenticated_via_jwt and actor.organization_id != organization_id:
        raise TenantIsolationError("Cross-tenant agent restore denied")
    agent = IdentityService.restore_agent(db, organization_id, agent_id)
    return _serialize_agent(agent)


class RotateKeyRequest(BaseModel):
    organization_id: str
    grace_hours: int = 24
    revoke_previous: bool = False


@router.post("/{agent_id}/rotate-key")
def rotate_agent_key(
    agent_id: str,
    body: RotateKeyRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.authenticated_via_jwt and actor.organization_id != body.organization_id:
        raise TenantIsolationError("Cross-tenant key rotation denied")
    return IdentityService.rotate_agent_key(
        db=db,
        organization_id=body.organization_id,
        agent_id=agent_id,
        grace_hours=body.grace_hours,
        revoke_previous=body.revoke_previous,
    )


@router.post("/{agent_id}/keys/{version}/revoke")
def revoke_agent_key_version(
    agent_id: str,
    version: int,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.authenticated_via_jwt and actor.organization_id != organization_id:
        raise TenantIsolationError("Cross-tenant key version revocation denied")
    kv = IdentityService.revoke_key_version(db, organization_id, agent_id, version)
    return {
        "agent_id": kv.agent_id,
        "version": kv.version,
        "status": kv.status,
    }

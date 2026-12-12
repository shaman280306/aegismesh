"""JWT authentication and Role-Based Access Control (RBAC) dependencies."""

from dataclasses import dataclass

from fastapi import Depends, Header
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AegisMeshError, TenantIsolationError
from app.core.security import decode_access_token
from app.database.models import Membership, User
from app.database.session import get_db


@dataclass
class CurrentActor:
    user_id: str
    email: str
    organization_id: str
    role: str
    authenticated_via_jwt: bool = False


def get_current_actor(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> CurrentActor:
    settings = get_settings()

    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        try:
            claims = decode_access_token(token)
        except Exception as exc:
            raise AegisMeshError("Invalid or expired JWT access token", code="UNAUTHORIZED", status_code=401) from exc

        user_id = claims.get("sub")
        org_id = claims.get("org")
        user = db.query(User).filter(User.id == user_id, User.status == "ACTIVE").first()
        if not user:
            raise AegisMeshError("Authenticated user not found or suspended", code="UNAUTHORIZED", status_code=401)

        membership = (
            db.query(Membership)
            .filter(Membership.user_id == user.id, Membership.organization_id == org_id)
            .first()
        )
        if not membership:
            raise TenantIsolationError("User lacks membership in token organization")

        return CurrentActor(
            user_id=user.id,
            email=user.email,
            organization_id=org_id,
            role=membership.role.upper(),
            authenticated_via_jwt=True,
        )

    if settings.require_auth:
        raise AegisMeshError("Missing Bearer authentication token", code="UNAUTHORIZED", status_code=401)

    # Local dev / legacy V1 SDK compatibility fallback
    fallback_membership = db.query(Membership).order_by(Membership.created_at.asc()).first()
    if fallback_membership:
        user = db.query(User).filter(User.id == fallback_membership.user_id).first()
        return CurrentActor(
            user_id=fallback_membership.user_id,
            email=user.email if user else "researcher@aegismesh.local",
            organization_id=fallback_membership.organization_id,
            role="OWNER",
            authenticated_via_jwt=False,
        )

    return CurrentActor(
        user_id="system-local",
        email="researcher@aegismesh.local",
        organization_id="",
        role="OWNER",
        authenticated_via_jwt=False,
    )


def require_role(*allowed_roles: str):
    allowed = {r.upper() for r in allowed_roles}

    def dependency(actor: CurrentActor = Depends(get_current_actor)) -> CurrentActor:
        if actor.authenticated_via_jwt and actor.role.upper() not in allowed:
            raise AegisMeshError(
                f"Role '{actor.role}' is not permitted; requires one of {sorted(allowed)}",
                code="RBAC_INSUFFICIENT_ROLE",
                status_code=403,
            )
        return actor

    return dependency

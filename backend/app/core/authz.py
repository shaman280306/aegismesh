"""JWT authentication, Service API Key verification, and RBAC / Scope enforcement."""

from dataclasses import dataclass, field

from fastapi import Depends, Header
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AegisMeshError, TenantIsolationError
from app.core.security import decode_access_token
from app.database.models import Membership, User
from app.database.session import get_db
from app.organizations.api_keys import ApiKeyService


@dataclass
class CurrentActor:
    user_id: str
    email: str
    organization_id: str
    role: str
    authenticated_via_jwt: bool = False
    auth_type: str = "local_dev"  # jwt | api_key | local_dev
    scopes: list[str] = field(default_factory=lambda: ["*"])


def get_current_actor(
    authorization: str | None = Header(default=None),
    x_aegis_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> CurrentActor:
    settings = get_settings()

    if x_aegis_api_key:
        key_row = ApiKeyService.verify_api_key(db, x_aegis_api_key.strip())
        creator = db.query(User).filter(User.id == key_row.created_by_user_id).first()
        return CurrentActor(
            user_id=key_row.created_by_user_id,
            email=creator.email if creator else f"apikey:{key_row.key_prefix}",
            organization_id=key_row.organization_id,
            role="SERVICE_KEY",
            authenticated_via_jwt=False,
            auth_type="api_key",
            scopes=list(key_row.scopes or []),
        )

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
            auth_type="jwt",
            scopes=["*"],
        )

    if settings.require_auth:
        raise AegisMeshError("Missing Bearer token or X-Aegis-API-Key", code="UNAUTHORIZED", status_code=401)

    fallback_membership = db.query(Membership).order_by(Membership.created_at.asc()).first()
    if fallback_membership:
        user = db.query(User).filter(User.id == fallback_membership.user_id).first()
        return CurrentActor(
            user_id=fallback_membership.user_id,
            email=user.email if user else "researcher@aegismesh.local",
            organization_id=fallback_membership.organization_id,
            role="OWNER",
            authenticated_via_jwt=False,
            auth_type="local_dev",
            scopes=["*"],
        )

    return CurrentActor(
        user_id="system-local",
        email="researcher@aegismesh.local",
        organization_id="",
        role="OWNER",
        authenticated_via_jwt=False,
        auth_type="local_dev",
        scopes=["*"],
    )


def require_role(*allowed_roles: str):
    allowed = {r.upper() for r in allowed_roles}

    def dependency(actor: CurrentActor = Depends(get_current_actor)) -> CurrentActor:
        if actor.auth_type == "api_key":
            raise AegisMeshError(
                "Service API keys cannot perform user RBAC administrative mutations",
                code="RBAC_INSUFFICIENT_ROLE",
                status_code=403,
            )
        if actor.authenticated_via_jwt and actor.role.upper() not in allowed:
            raise AegisMeshError(
                f"Role '{actor.role}' is not permitted; requires one of {sorted(allowed)}",
                code="RBAC_INSUFFICIENT_ROLE",
                status_code=403,
            )
        return actor

    return dependency


def require_scope(required_scope: str):
    def dependency(actor: CurrentActor = Depends(get_current_actor)) -> CurrentActor:
        if actor.auth_type == "api_key":
            if "*" not in actor.scopes and required_scope not in actor.scopes:
                raise AegisMeshError(
                    f"API key lacks required scope '{required_scope}'",
                    code="API_KEY_SCOPE_DENIED",
                    status_code=403,
                )
        return actor

    return dependency

"""Authentication, registration, JWT login, and local demo workspace bootstrap endpoints."""

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, get_optional_actor, require_role
from app.core.config import get_settings
from app.core.exceptions import AegisMeshError, TenantIsolationError
from app.core.security import create_access_token, hash_password, verify_password
from app.database.models import Membership, Organization, User
from app.database.session import get_db
from app.organizations.api_keys import ApiKeyService
from app.organizations.service import OrganizationService

router = APIRouter(prefix="/auth", tags=["auth"])


class BootstrapRequest(BaseModel):
    org_name: str = "AegisMesh Research Lab"
    org_slug: str = "aegismesh-demo"
    user_email: str = "researcher@aegismesh.local"
    user_name: str = "Principal Security Researcher"


class RegisterUserRequest(BaseModel):
    email: str
    full_name: str
    password: str
    organization_id: str | None = None
    org_name: str = "AegisMesh Research Lab"
    org_slug: str = "aegismesh-demo"
    role: str = "RESEARCHER"


class LoginRequest(BaseModel):
    email: str
    password: str
    organization_id: str | None = None


def _ensure_demo_bootstrap_allowed() -> None:
    settings = get_settings()
    if settings.is_production or not settings.auto_seed_demo or settings.require_auth:
        raise AegisMeshError(
            "Demo bootstrap and passwordless demo sessions are disabled when REQUIRE_AUTH=true or in production",
            code="DEMO_BOOTSTRAP_DISABLED",
            status_code=403,
        )


@router.post("/bootstrap")
def bootstrap_demo(body: BootstrapRequest | None = None, db: Session = Depends(get_db)) -> dict:
    _ensure_demo_bootstrap_allowed()
    req = body or BootstrapRequest()
    return OrganizationService.bootstrap_demo_workspace(
        db=db,
        org_name=req.org_name,
        org_slug=req.org_slug,
        user_email=req.user_email,
        user_name=req.user_name,
    )


@router.post("/demo-session")
def demo_session(db: Session = Depends(get_db)) -> dict:
    """One-click demo researcher/owner session for zero-friction local evaluation."""
    _ensure_demo_bootstrap_allowed()
    return OrganizationService.bootstrap_demo_workspace(db=db)


@router.post("/register")
def register_user(
    body: RegisterUserRequest,
    actor: CurrentActor | None = Depends(get_optional_actor),
    db: Session = Depends(get_db),
) -> dict:
    role = body.role.upper()
    if role not in ("OWNER", "ADMIN", "RESEARCHER", "VIEWER"):
        raise AegisMeshError("Invalid role", code="INVALID_ROLE", status_code=400)

    existing = db.query(User).filter(User.email == body.email).first()
    if existing:
        raise AegisMeshError("Email already registered", code="EMAIL_EXISTS", status_code=409)

    target_org: Organization | None = None
    if body.organization_id:
        target_org = OrganizationService.get_organization(db, body.organization_id)
    else:
        target_org = db.query(Organization).filter(Organization.slug == body.org_slug).first()

    if target_org is not None:
        # Joining an existing organization requires an authenticated OWNER/ADMIN of that organization
        if actor is None or actor.auth_type != "jwt":
            raise AegisMeshError(
                "Adding members to an existing organization requires authenticated OWNER or ADMIN credentials",
                code="ORG_JOIN_REQUIRES_ADMIN",
                status_code=403,
            )
        if actor.organization_id != target_org.id:
            raise TenantIsolationError("Cross-tenant user registration denied")
        if actor.role.upper() not in ("OWNER", "ADMIN"):
            raise AegisMeshError(
                "Only OWNER or ADMIN can add users to an existing organization",
                code="RBAC_INSUFFICIENT_ROLE",
                status_code=403,
            )
        if role == "OWNER" and actor.role.upper() != "OWNER":
            raise AegisMeshError("Only an existing OWNER can provision another OWNER", code="RBAC_INSUFFICIENT_ROLE", status_code=403)
        org = target_org
    else:
        org = Organization(name=body.org_name, slug=body.org_slug)
        db.add(org)
        db.flush()
        OrganizationService.ensure_default_policy(db, org.id)

    user = User(
        email=body.email,
        full_name=body.full_name,
        password_hash=hash_password(body.password),
        status="ACTIVE",
    )
    db.add(user)
    db.flush()

    membership = Membership(user_id=user.id, organization_id=org.id, role=role)
    db.add(membership)
    db.commit()

    token = create_access_token(subject=user.id, organization_id=org.id)
    return {
        "organization": {"id": org.id, "name": org.name, "slug": org.slug},
        "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "role": membership.role},
        "access_token": token,
        "token_type": "bearer",
    }


@router.post("/login")
def login(body: LoginRequest, db: Session = Depends(get_db)) -> dict:
    user = db.query(User).filter(User.email == body.email).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise AegisMeshError("Invalid email or password", code="INVALID_CREDENTIALS", status_code=401)
    if user.status != "ACTIVE":
        raise AegisMeshError("User account is suspended", code="USER_SUSPENDED", status_code=403)

    query = db.query(Membership).filter(Membership.user_id == user.id)
    if body.organization_id:
        query = query.filter(Membership.organization_id == body.organization_id)
    membership = query.first()
    if not membership:
        raise AegisMeshError("User has no organization membership", code="NO_MEMBERSHIP", status_code=403)

    org = OrganizationService.get_organization(db, membership.organization_id)
    token = create_access_token(subject=user.id, organization_id=org.id)
    return {
        "organization": {"id": org.id, "name": org.name, "slug": org.slug},
        "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "role": membership.role},
        "access_token": token,
        "token_type": "bearer",
    }


@router.get("/me")
def get_me(actor: CurrentActor = Depends(get_current_actor)) -> dict:
    return {
        "user_id": actor.user_id,
        "email": actor.email,
        "organization_id": actor.organization_id,
        "role": actor.role,
        "auth_type": actor.auth_type,
        "scopes": actor.scopes,
    }


class CreateApiKeyRequest(BaseModel):
    organization_id: str
    name: str
    scopes: list[str] = Field(default_factory=lambda: ["authorize:eval", "rag:query", "mcp:rpc"])
    ttl_days: int | None = None


@router.post("/api-keys")
def create_api_key(
    body: CreateApiKeyRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    assert_org_access(actor, body.organization_id)
    row, raw_key = ApiKeyService.create_api_key(
        db=db,
        organization_id=body.organization_id,
        created_by_user_id=actor.user_id if actor.user_id != "system-local" else db.query(User).first().id,
        name=body.name,
        scopes=body.scopes,
        ttl_days=body.ttl_days,
    )
    return {
        "id": row.id,
        "organization_id": row.organization_id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "raw_key": raw_key,
        "scopes": row.scopes,
        "is_active": row.is_active,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "created_at": row.created_at.isoformat(),
    }


@router.get("/api-keys")
def list_api_keys(
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict]:
    assert_org_access(actor, organization_id)
    return ApiKeyService.list_api_keys(db, organization_id)


@router.post("/api-keys/{key_id}/revoke")
def revoke_api_key(
    key_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict:
    assert_org_access(actor, organization_id)
    row = ApiKeyService.revoke_api_key(db, organization_id, key_id)
    return {
        "id": row.id,
        "key_prefix": row.key_prefix,
        "is_active": row.is_active,
    }

"""Authentication, registration, JWT login, and local demo workspace bootstrap endpoints."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.exceptions import AegisMeshError
from app.core.security import create_access_token, hash_password, verify_password
from app.database.models import Membership, Organization, User
from app.database.session import get_db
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


@router.post("/bootstrap")
def bootstrap_demo(body: BootstrapRequest | None = None, db: Session = Depends(get_db)) -> dict:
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
    return OrganizationService.bootstrap_demo_workspace(db=db)


@router.post("/register")
def register_user(body: RegisterUserRequest, db: Session = Depends(get_db)) -> dict:
    role = body.role.upper()
    if role not in ("OWNER", "ADMIN", "RESEARCHER", "VIEWER"):
        raise AegisMeshError("Invalid role", code="INVALID_ROLE", status_code=400)

    existing = db.query(User).filter(User.email == body.email).first()
    if existing:
        raise AegisMeshError("Email already registered", code="EMAIL_EXISTS", status_code=409)

    if body.organization_id:
        org = OrganizationService.get_organization(db, body.organization_id)
    else:
        org = db.query(Organization).filter(Organization.slug == body.org_slug).first()
        if not org:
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

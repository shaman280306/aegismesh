"""Organization and tenant bootstrap services."""

from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError
from app.core.security import create_access_token, hash_password
from app.database.models import Membership, Organization, Policy, User

DEFAULT_POLICY_DEFINITION = {
    "version": 1,
    "fail_closed": True,
    "mutating_actions": ["write", "update", "delete", "send_external", "export"],
    "block_tainted_provenance": True,
    "require_verified_internal_for_mutation": True,
    "require_approval_actions": [],
    "enforce_capability_attenuation": True,
    "enforce_nonce_replay_guard": True,
}


class OrganizationService:
    @staticmethod
    def get_organization(db: Session, organization_id: str) -> Organization:
        org = db.query(Organization).filter(Organization.id == organization_id).first()
        if not org:
            raise ResourceNotFoundError(f"Organization {organization_id} not found")
        return org

    @staticmethod
    def ensure_default_policy(db: Session, organization_id: str) -> Policy:
        existing = (
            db.query(Policy)
            .filter(Policy.organization_id == organization_id, Policy.is_active.is_(True))
            .first()
        )
        if existing:
            return existing
        policy = Policy(
            organization_id=organization_id,
            name="aegismesh-default-policy",
            version=1,
            is_active=True,
            policy_definition=DEFAULT_POLICY_DEFINITION,
        )
        db.add(policy)
        db.flush()
        return policy

    @classmethod
    def bootstrap_demo_workspace(
        cls,
        db: Session,
        org_name: str = "AegisMesh Research Lab",
        org_slug: str = "aegismesh-demo",
        user_email: str = "researcher@aegismesh.local",
        user_name: str = "Principal Security Researcher",
    ) -> dict:
        org = db.query(Organization).filter(Organization.slug == org_slug).first()
        if not org:
            org = Organization(name=org_name, slug=org_slug)
            db.add(org)
            db.flush()

        user = db.query(User).filter(User.email == user_email).first()
        if not user:
            user = User(
                email=user_email,
                full_name=user_name,
                password_hash=hash_password("aegismesh-local-dev"),
                status="ACTIVE",
            )
            db.add(user)
            db.flush()

        membership = (
            db.query(Membership)
            .filter(Membership.user_id == user.id, Membership.organization_id == org.id)
            .first()
        )
        if not membership:
            membership = Membership(user_id=user.id, organization_id=org.id, role="OWNER")
            db.add(membership)
            db.flush()

        policy = cls.ensure_default_policy(db, org.id)
        db.commit()

        token = create_access_token(subject=user.id, organization_id=org.id)
        return {
            "organization": {
                "id": org.id,
                "name": org.name,
                "slug": org.slug,
            },
            "user": {
                "id": user.id,
                "email": user.email,
                "full_name": user.full_name,
                "role": membership.role,
            },
            "active_policy": {
                "id": policy.id,
                "name": policy.name,
                "version": policy.version,
            },
            "access_token": token,
        }

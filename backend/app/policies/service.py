"""Policy CRUD, versioning, and dry-run simulation service."""

from typing import Any

from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError
from app.database.models import Policy
from app.organizations.service import DEFAULT_POLICY_DEFINITION, OrganizationService
from app.policies.engine import AuthorizationRequest, DeterministicPolicyEvaluator


class PolicyService:
    _evaluator = DeterministicPolicyEvaluator()

    @staticmethod
    def get_active_policy(db: Session, organization_id: str) -> Policy:
        policy = (
            db.query(Policy)
            .filter(Policy.organization_id == organization_id, Policy.is_active.is_(True))
            .order_by(Policy.version.desc())
            .first()
        )
        if not policy:
            policy = OrganizationService.ensure_default_policy(db, organization_id)
            db.commit()
            db.refresh(policy)
        return policy

    @staticmethod
    def list_policies(db: Session, organization_id: str) -> list[Policy]:
        return (
            db.query(Policy)
            .filter(Policy.organization_id == organization_id)
            .order_by(Policy.name.asc(), Policy.version.desc())
            .all()
        )

    @staticmethod
    def create_policy_version(
        db: Session,
        organization_id: str,
        name: str,
        policy_definition: dict[str, Any],
        activate: bool = True,
    ) -> Policy:
        latest = (
            db.query(Policy)
            .filter(Policy.organization_id == organization_id, Policy.name == name)
            .order_by(Policy.version.desc())
            .first()
        )
        next_version = (latest.version + 1) if latest else 1

        if activate:
            existing_active = (
                db.query(Policy)
                .filter(Policy.organization_id == organization_id, Policy.is_active.is_(True))
                .all()
            )
            for p in existing_active:
                p.is_active = False

        merged = {**DEFAULT_POLICY_DEFINITION, **policy_definition}
        policy = Policy(
            organization_id=organization_id,
            name=name,
            version=next_version,
            is_active=activate,
            policy_definition=merged,
        )
        db.add(policy)
        db.commit()
        db.refresh(policy)
        return policy

    @classmethod
    def simulate_policy(
        cls,
        db: Session,
        organization_id: str,
        task_id: str,
        agent_id: str,
        action: str,
        resource: str,
        capability_id: str | None = None,
        override_policy_definition: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if override_policy_definition is not None:
            policy_def = {**DEFAULT_POLICY_DEFINITION, **override_policy_definition}
        else:
            policy_def = cls.get_active_policy(db, organization_id).policy_definition

        req = AuthorizationRequest(
            organization_id=organization_id,
            task_id=task_id,
            agent_id=agent_id,
            action=action,
            resource=resource,
            capability_id=capability_id,
            dry_run=True,
        )
        result = cls._evaluator.evaluate(db, req, policy_def)
        return {
            "dry_run": True,
            "decision": result.decision,
            "reason_code": result.reason_code,
            "reason_detail": result.reason_detail,
            "violated_rules": result.violated_rules,
            "capability_id": result.capability_id,
            "provenance_summary": result.provenance_summary,
            "latency_ms": result.latency_ms,
        }

    @staticmethod
    def activate_policy(db: Session, organization_id: str, policy_id: str) -> Policy:
        target = db.query(Policy).filter(Policy.id == policy_id, Policy.organization_id == organization_id).first()
        if not target:
            raise ResourceNotFoundError(f"Policy {policy_id} not found")
        for p in db.query(Policy).filter(Policy.organization_id == organization_id, Policy.is_active.is_(True)).all():
            p.is_active = False
        target.is_active = True
        db.commit()
        db.refresh(target)
        return target

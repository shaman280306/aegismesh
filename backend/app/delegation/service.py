"""Parent-child delegation graph, 5-invariant capability attenuation, and replay protection."""

import secrets
import threading
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.capabilities.service import (
    is_action_subset,
    is_resource_subset,
    normalize_utc,
    sign_capability,
    verify_capability_signature,
)
from app.core.exceptions import (
    AegisMeshError,
    CapabilityAttenuationError,
    ResourceNotFoundError,
    SignatureVerificationError,
    TenantIsolationError,
)
from app.core.security import sha256_hex
from app.database.base import new_uuid
from app.database.models import Agent, Capability, ConsumedNonce, Delegation, SecurityAlert
from app.identity.service import IdentityService
from app.tasks.service import TaskService

_NONCE_CACHE_LOCK = threading.Lock()
_IN_PROCESS_CONSUMED_NONCES: dict[str, datetime] = {}


def clear_nonce_cache() -> None:
    """Clear in-process nonce cache (used in isolated unit tests)."""
    with _NONCE_CACHE_LOCK:
        _IN_PROCESS_CONSUMED_NONCES.clear()


class DelegationService:
    @staticmethod
    def is_nonce_consumed(db: Session, nonce: str) -> bool:
        now = datetime.now(timezone.utc)
        with _NONCE_CACHE_LOCK:
            expired_keys = [k for k, exp in _IN_PROCESS_CONSUMED_NONCES.items() if exp < now]
            for k in expired_keys:
                _IN_PROCESS_CONSUMED_NONCES.pop(k, None)
            if nonce in _IN_PROCESS_CONSUMED_NONCES:
                return True
        row = db.query(ConsumedNonce).filter(ConsumedNonce.nonce == nonce).first()
        if row:
            with _NONCE_CACHE_LOCK:
                _IN_PROCESS_CONSUMED_NONCES[nonce] = normalize_utc(row.expires_at)
            return True
        return False

    @staticmethod
    def mark_nonce_consumed(db: Session, capability: Capability) -> None:
        existing = db.query(ConsumedNonce).filter(ConsumedNonce.nonce == capability.nonce).first()
        if not existing:
            db.add(
                ConsumedNonce(
                    organization_id=capability.organization_id,
                    nonce=capability.nonce,
                    capability_id=capability.id,
                    expires_at=normalize_utc(capability.expires_at),
                )
            )
            db.flush()
        with _NONCE_CACHE_LOCK:
            _IN_PROCESS_CONSUMED_NONCES[capability.nonce] = normalize_utc(capability.expires_at)

    @staticmethod
    def _record_rejected_delegation(
        db: Session,
        organization_id: str,
        task_id: str,
        parent_agent_id: str,
        child_agent_id: str,
        parent_delegation_id: str | None,
        reason: str,
    ) -> None:
        delegation = Delegation(
            organization_id=organization_id,
            task_id=task_id,
            parent_agent_id=parent_agent_id,
            child_agent_id=child_agent_id,
            parent_delegation_id=parent_delegation_id,
            status="REJECTED",
            rejection_reason=reason,
        )
        db.add(delegation)
        alert = SecurityAlert(
            organization_id=organization_id,
            task_id=task_id,
            severity="HIGH",
            classification="PRIVILEGE_ESCALATION",
            description=f"Delegation rejected ({parent_agent_id} -> {child_agent_id}): {reason}",
            status="OPEN",
        )
        db.add(alert)
        db.commit()

    @classmethod
    def create_delegation(
        cls,
        db: Session,
        organization_id: str,
        task_id: str,
        parent_agent_id: str,
        child_agent_id: str,
        allowed_actions: list[str],
        allowed_resources: list[str],
        ttl_seconds: int = 900,
        max_uses: int = 5,
        parent_delegation_id: str | None = None,
        parent_capability_id: str | None = None,
        issuer_private_key_pem: str | None = None,
    ) -> tuple[Delegation, Capability]:
        task = TaskService.get_task(db, organization_id, task_id)
        parent_agent = IdentityService.get_agent(db, organization_id, parent_agent_id)
        child_agent = IdentityService.get_agent(db, organization_id, child_agent_id)

        if parent_agent.status != "ACTIVE":
            reason = f"Parent agent {parent_agent.name} is {parent_agent.status}"
            cls._record_rejected_delegation(
                db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
            )
            raise CapabilityAttenuationError(reason)

        if child_agent.status != "ACTIVE":
            reason = f"Child agent {child_agent.name} is {child_agent.status}"
            cls._record_rejected_delegation(
                db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
            )
            raise CapabilityAttenuationError(reason)

        if parent_agent.id == child_agent.id:
            reason = "Self-delegation is not permitted"
            cls._record_rejected_delegation(
                db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
            )
            raise CapabilityAttenuationError(reason)

        now = datetime.now(timezone.utc)
        child_expires_at = now + timedelta(seconds=ttl_seconds)

        # Locate parent capability if specified or if parent is not a root SUPERVISOR
        parent_cap: Capability | None = None
        if parent_capability_id:
            parent_cap = db.query(Capability).filter(Capability.id == parent_capability_id).first()
            if not parent_cap:
                raise ResourceNotFoundError(f"Parent capability {parent_capability_id} not found")
        elif parent_delegation_id:
            parent_cap = (
                db.query(Capability)
                .filter(Capability.delegation_id == parent_delegation_id)
                .order_by(Capability.created_at.desc())
                .first()
            )
            if not parent_cap:
                raise ResourceNotFoundError(f"Parent delegation {parent_delegation_id} capability not found")
        elif parent_agent.role_type != "SUPERVISOR":
            parent_cap = (
                db.query(Capability)
                .filter(
                    Capability.organization_id == organization_id,
                    Capability.task_id == task.id,
                    Capability.subject_agent_id == parent_agent.id,
                    Capability.is_revoked.is_(False),
                )
                .order_by(Capability.created_at.desc())
                .first()
            )
            if not parent_cap:
                reason = (
                    f"Non-supervisor agent {parent_agent.name} ({parent_agent.role_type}) "
                    "cannot mint root capabilities without a parent capability"
                )
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)

        # Enforce 5 capability attenuation invariants if parent_cap exists
        if parent_cap is not None:
            if parent_cap.organization_id != organization_id:
                raise TenantIsolationError("Cross-tenant parent capability denied")
            if parent_cap.task_id != task.id:
                reason = "Task binding invariant violated: child task_id != parent task_id"
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)
            if parent_cap.subject_agent_id != parent_agent.id:
                reason = "Delegation chain continuity violated: parent agent is not subject of parent capability"
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)
            if parent_cap.is_revoked:
                reason = "Parent capability has been revoked"
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)

            parent_issuer = IdentityService.get_agent(db, organization_id, parent_cap.issuer_agent_id)
            if not verify_capability_signature(parent_cap, parent_issuer, db=db):
                reason = "Parent capability Ed25519 signature verification failed"
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise SignatureVerificationError(reason)

            parent_exp = normalize_utc(parent_cap.expires_at)
            if now >= parent_exp:
                reason = "Parent capability has expired"
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)

            if child_expires_at > parent_exp:
                child_expires_at = parent_exp

            if not is_action_subset(allowed_actions, parent_cap.allowed_actions):
                reason = (
                    f"Action escalation blocked: requested {sorted(allowed_actions)} "
                    f"exceeds parent scope {sorted(parent_cap.allowed_actions)}"
                )
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)

            if not is_resource_subset(allowed_resources, parent_cap.allowed_resources):
                reason = (
                    f"Resource scope escalation blocked: requested {allowed_resources} "
                    f"exceeds parent resources {parent_cap.allowed_resources}"
                )
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)
        else:
            # Supervisor root delegation: still enforce supervisor metadata_json root bounds if declared
            root_actions = parent_agent.metadata_json.get("allowed_actions")
            root_resources = parent_agent.metadata_json.get("allowed_resources")
            if root_actions and not is_action_subset(allowed_actions, root_actions):
                reason = (
                    f"Supervisor root action escalation blocked: requested {sorted(allowed_actions)} "
                    f"exceeds supervisor ceiling {sorted(root_actions)}"
                )
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)
            if root_resources and not is_resource_subset(allowed_resources, root_resources):
                reason = (
                    f"Supervisor root resource escalation blocked: requested {allowed_resources} "
                    f"exceeds supervisor ceiling {root_resources}"
                )
                cls._record_rejected_delegation(
                    db, organization_id, task.id, parent_agent.id, child_agent.id, parent_delegation_id, reason
                )
                raise CapabilityAttenuationError(reason)

        if not allowed_actions or not allowed_resources:
            raise AegisMeshError("allowed_actions and allowed_resources must be non-empty", code="INVALID_CAPABILITY")

        priv_key = issuer_private_key_pem or IdentityService.get_local_private_key(organization_id, parent_agent.id, db=db)
        if not priv_key:
            raise SignatureVerificationError("Issuer private key unavailable to sign attenuated capability")

        delegation = Delegation(
            organization_id=organization_id,
            task_id=task.id,
            parent_agent_id=parent_agent.id,
            child_agent_id=child_agent.id,
            parent_delegation_id=parent_delegation_id or (parent_cap.delegation_id if parent_cap else None),
            status="ACTIVE",
        )
        db.add(delegation)
        db.flush()

        cap_id = new_uuid()
        nonce = secrets.token_urlsafe(24)
        signature_b64 = sign_capability(
            priv_key,
            cap_id=cap_id,
            task_id=task.id,
            issuer_agent_id=parent_agent.id,
            subject_agent_id=child_agent.id,
            allowed_actions=allowed_actions,
            allowed_resources=allowed_resources,
            max_uses=max_uses,
            nonce=nonce,
            expires_at=child_expires_at,
        )

        capability = Capability(
            id=cap_id,
            organization_id=organization_id,
            delegation_id=delegation.id,
            task_id=task.id,
            issuer_agent_id=parent_agent.id,
            subject_agent_id=child_agent.id,
            allowed_actions=sorted(set(allowed_actions)),
            allowed_resources=sorted(set(allowed_resources)),
            max_uses=max_uses,
            uses_count=0,
            nonce=nonce,
            expires_at=child_expires_at,
            signature_b64=signature_b64,
            is_revoked=False,
        )
        db.add(capability)
        db.flush()

        integrity_label = "TRUSTED_PRINCIPAL" if parent_agent.role_type == "SUPERVISOR" else "VERIFIED_INTERNAL"
        HashChainService.append_record(
            db,
            __import__("app.database.models", fromlist=["ProvenanceEvent"]).ProvenanceEvent,
            organization_id=organization_id,
            task_id=task.id,
            source_type="AGENT",
            source_id=parent_agent.id,
            destination_agent_id=child_agent.id,
            edge_type="DELEGATION",
            integrity_label=integrity_label,
            payload_hash=sha256_hex({"delegation_id": delegation.id, "capability_id": capability.id}),
        )

        db.commit()
        db.refresh(delegation)
        db.refresh(capability)
        return delegation, capability

    @staticmethod
    def list_delegations(db: Session, organization_id: str, task_id: str | None = None) -> list[dict]:
        query = db.query(Delegation).filter(Delegation.organization_id == organization_id)
        if task_id:
            query = query.filter(Delegation.task_id == task_id)
        delegations = query.order_by(Delegation.created_at.desc()).all()

        results = []
        for d in delegations:
            cap = db.query(Capability).filter(Capability.delegation_id == d.id).first()
            results.append(
                {
                    "delegation": d,
                    "capability": cap,
                }
            )
        return results

"""Human-in-the-Loop (HITL) approval queue and cryptographic override service."""

from datetime import datetime, timezone
import hmac
import hashlib
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AegisMeshError, ResourceNotFoundError, TenantIsolationError
from app.core.security import canonical_json
from app.database.models import Agent, ApprovalRequest, Task, User
from app.provenance.service import ProvenanceService


class ApprovalService:
    @staticmethod
    def create_approval_request(
        db: Session,
        organization_id: str,
        task_id: str,
        decision_id: str,
        agent_id: str,
        action: str,
        resource: str,
        request_payload: dict[str, Any] | None = None,
        taint_context: dict[str, Any] | None = None,
    ) -> ApprovalRequest:
        req = ApprovalRequest(
            organization_id=organization_id,
            task_id=task_id,
            decision_id=decision_id,
            agent_id=agent_id,
            action=action,
            resource=resource,
            request_payload=request_payload or {},
            taint_context=taint_context or {},
            status="PENDING",
        )
        db.add(req)
        db.commit()
        db.refresh(req)
        return req

    @staticmethod
    def list_approvals(
        db: Session,
        organization_id: str,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        query = db.query(ApprovalRequest).filter(ApprovalRequest.organization_id == organization_id)
        if status:
            query = query.filter(ApprovalRequest.status == status.upper())
        rows = query.order_by(ApprovalRequest.created_at.desc()).all()

        agents = {a.id: a.name for a in db.query(Agent).filter(Agent.organization_id == organization_id).all()}
        tasks = {t.id: t.title for t in db.query(Task).filter(Task.organization_id == organization_id).all()}

        return [
            {
                "id": r.id,
                "organization_id": r.organization_id,
                "task_id": r.task_id,
                "task_title": tasks.get(r.task_id, r.task_id),
                "decision_id": r.decision_id,
                "agent_id": r.agent_id,
                "agent_name": agents.get(r.agent_id, r.agent_id),
                "action": r.action,
                "resource": r.resource,
                "request_payload": r.request_payload,
                "taint_context": r.taint_context,
                "status": r.status,
                "reviewer_user_id": r.reviewer_user_id,
                "reviewer_note": r.reviewer_note,
                "override_signature": r.override_signature,
                "created_at": r.created_at.isoformat(),
                "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            }
            for r in rows
        ]

    @classmethod
    def resolve_approval(
        cls,
        db: Session,
        organization_id: str,
        approval_id: str,
        reviewer_user_id: str,
        decision: str,
        reviewer_note: str = "",
    ) -> dict[str, Any]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if not req:
            raise ResourceNotFoundError(f"ApprovalRequest {approval_id} not found")
        if req.organization_id != organization_id:
            raise TenantIsolationError("Cross-tenant access to approval request denied")
        if req.status != "PENDING":
            raise AegisMeshError(f"ApprovalRequest is already {req.status}", code="APPROVAL_ALREADY_RESOLVED", status_code=409)

        reviewer = db.query(User).filter(User.id == reviewer_user_id).first()
        if not reviewer:
            raise ResourceNotFoundError(f"Reviewer user {reviewer_user_id} not found")

        decision_upper = decision.upper()
        if decision_upper not in ("APPROVE", "REJECT"):
            raise AegisMeshError("decision must be APPROVE or REJECT", code="INVALID_APPROVAL_DECISION", status_code=400)

        now = datetime.now(timezone.utc)
        req.reviewer_user_id = reviewer_user_id
        req.reviewer_note = reviewer_note
        req.resolved_at = now

        if decision_upper == "REJECT":
            req.status = "REJECTED"
            db.commit()
            db.refresh(req)
            return {
                "approval": {
                    "id": req.id,
                    "status": req.status,
                    "reviewer_user_id": req.reviewer_user_id,
                    "reviewer_note": req.reviewer_note,
                    "resolved_at": req.resolved_at.isoformat() if req.resolved_at else None,
                },
                "execution_result": None,
            }

        # Sign cryptographic human override token
        settings = get_settings()
        override_payload = {
            "approval_id": req.id,
            "task_id": req.task_id,
            "agent_id": req.agent_id,
            "action": req.action,
            "resource": req.resource,
            "reviewer_user_id": reviewer_user_id,
            "resolved_at": now.isoformat(),
        }
        sig = hmac.new(
            settings.aegis_secret_key.encode("utf-8"),
            canonical_json(override_payload).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        req.status = "APPROVED"
        req.override_signature = sig
        db.commit()
        db.refresh(req)

        # Record HUMAN_APPROVED provenance override bound to exact (action, resource)
        ProvenanceService.record_event(
            db=db,
            organization_id=organization_id,
            task_id=req.task_id,
            source_type="USER",
            source_id=reviewer_user_id,
            destination_agent_id=req.agent_id,
            edge_type="APPROVAL",
            integrity_label="HUMAN_APPROVED",
            payload={"action": req.action, "resource": req.resource},
        )

        # Re-execute held action through guarded executor
        from app.execution.service import ExecutionService

        exec_out = ExecutionService.execute_guarded_action(
            db=db,
            organization_id=organization_id,
            task_id=req.task_id,
            agent_id=req.agent_id,
            action=req.action,
            resource=req.resource,
            request_payload=req.request_payload,
        )
        eff = exec_out["effect"]
        dec = exec_out["decision"]
        ex = exec_out["execution"]

        return {
            "approval": {
                "id": req.id,
                "status": req.status,
                "reviewer_user_id": req.reviewer_user_id,
                "reviewer_note": req.reviewer_note,
                "override_signature": req.override_signature,
                "resolved_at": req.resolved_at.isoformat() if req.resolved_at else None,
            },
            "execution_result": {
                "execution_status": ex.execution_status if ex else None,
                "decision": dec.decision if hasattr(dec, "decision") else dec.get("decision"),
                "reason_code": dec.reason_code if hasattr(dec, "reason_code") else dec.get("reason_code"),
                "before_state_hash": eff.before_state_hash if hasattr(eff, "before_state_hash") else eff.get("before_state_hash"),
                "after_state_hash": eff.after_state_hash if hasattr(eff, "after_state_hash") else eff.get("after_state_hash"),
                "state_mutated": eff.state_mutated if hasattr(eff, "state_mutated") else eff.get("state_mutated"),
            },
        }

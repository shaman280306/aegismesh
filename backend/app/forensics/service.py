"""Time-travel task state reconstruction and counterfactual What-If policy replay engine."""

from typing import Any

from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError, TenantIsolationError
from app.database.models import (
    A2AMessage,
    Agent,
    ApprovalRequest,
    Capability,
    Delegation,
    EffectRecord,
    ExecutionEvent,
    Policy,
    PolicyDecision,
    ProvenanceEvent,
    SecurityAlert,
    SharedMemoryEntry,
)
from app.organizations.service import DEFAULT_POLICY_DEFINITION
from app.policies.engine import AuthorizationRequest, DeterministicPolicyEvaluator
from app.policies.service import PolicyService
from app.tasks.service import TaskService


class ForensicService:
    @staticmethod
    def get_task_timeline(db: Session, organization_id: str, task_id: str) -> dict[str, Any]:
        task = TaskService.get_task(db, organization_id, task_id)
        agents = {a.id: a.name for a in db.query(Agent).filter(Agent.organization_id == organization_id).all()}

        frames: list[dict[str, Any]] = []

        delegations = (
            db.query(Delegation)
            .filter(Delegation.organization_id == organization_id, Delegation.task_id == task_id)
            .all()
        )
        caps_by_del = {
            c.delegation_id: c
            for c in db.query(Capability)
            .filter(Capability.organization_id == organization_id, Capability.task_id == task_id)
            .all()
        }
        for d in delegations:
            c = caps_by_del.get(d.id)
            frames.append(
                {
                    "timestamp": d.created_at.isoformat(),
                    "event_kind": "DELEGATION",
                    "actor": f"{agents.get(d.parent_agent_id, d.parent_agent_id)} -> {agents.get(d.child_agent_id, d.child_agent_id)}",
                    "status": d.status,
                    "summary": (
                        f"Scope actions={c.allowed_actions}, resources={c.allowed_resources}"
                        if c
                        else f"Rejected: {d.rejection_reason}"
                    ),
                    "before_state_hash": None,
                    "after_state_hash": None,
                    "state_mutated": False,
                    "details": {"delegation_id": d.id, "capability_id": c.id if c else None},
                }
            )

        for p in (
            db.query(ProvenanceEvent)
            .filter(ProvenanceEvent.organization_id == organization_id, ProvenanceEvent.task_id == task_id)
            .all()
        ):
            frames.append(
                {
                    "timestamp": p.created_at.isoformat(),
                    "event_kind": "PROVENANCE",
                    "actor": f"{p.source_type}:{agents.get(p.source_id, p.source_id)} -> {agents.get(p.destination_agent_id, p.destination_agent_id)}",
                    "status": p.integrity_label,
                    "summary": f"{p.edge_type} carrying {p.integrity_label}",
                    "before_state_hash": None,
                    "after_state_hash": None,
                    "state_mutated": False,
                    "details": {"payload_hash": p.payload_hash, "record_hash": p.record_hash},
                }
            )

        for m in (
            db.query(A2AMessage)
            .filter(A2AMessage.organization_id == organization_id, A2AMessage.task_id == task_id)
            .all()
        ):
            frames.append(
                {
                    "timestamp": m.created_at.isoformat(),
                    "event_kind": "A2A_MESSAGE",
                    "actor": f"{agents.get(m.sender_agent_id, m.sender_agent_id)} -> {agents.get(m.recipient_agent_id, m.recipient_agent_id)}",
                    "status": m.verification_status,
                    "summary": f"{m.message_type} seq=#{m.seq_num}",
                    "before_state_hash": None,
                    "after_state_hash": None,
                    "state_mutated": False,
                    "details": {"payload_hash": m.payload_hash, "seq_num": m.seq_num},
                }
            )

        for mem in (
            db.query(SharedMemoryEntry)
            .filter(SharedMemoryEntry.organization_id == organization_id, SharedMemoryEntry.task_id == task_id)
            .all()
        ):
            frames.append(
                {
                    "timestamp": mem.created_at.isoformat(),
                    "event_kind": "SHARED_MEMORY",
                    "actor": agents.get(mem.writer_agent_id, mem.writer_agent_id),
                    "status": mem.write_decision,
                    "summary": f"key={mem.memory_key} (tier={mem.provenance_tier})",
                    "before_state_hash": None,
                    "after_state_hash": None,
                    "state_mutated": mem.write_decision == "ALLOW",
                    "details": {"memory_value": mem.memory_value, "record_hash": mem.record_hash},
                }
            )

        decs_by_id = {
            d.id: d
            for d in db.query(PolicyDecision)
            .filter(PolicyDecision.organization_id == organization_id, PolicyDecision.task_id == task_id)
            .all()
        }
        effects_by_exec = {
            e.execution_event_id: e
            for e in db.query(EffectRecord)
            .filter(EffectRecord.organization_id == organization_id)
            .all()
        }
        for ex in (
            db.query(ExecutionEvent)
            .filter(ExecutionEvent.organization_id == organization_id, ExecutionEvent.task_id == task_id)
            .all()
        ):
            dec = decs_by_id.get(ex.decision_id)
            eff = effects_by_exec.get(ex.id)
            frames.append(
                {
                    "timestamp": ex.created_at.isoformat(),
                    "event_kind": "EXECUTION_EFFECT",
                    "actor": agents.get(ex.agent_id, ex.agent_id),
                    "status": dec.decision if dec else ex.execution_status,
                    "summary": f"{ex.action.upper()} {ex.resource} ({dec.reason_code if dec else ex.execution_status})",
                    "before_state_hash": eff.before_state_hash if eff else None,
                    "after_state_hash": eff.after_state_hash if eff else None,
                    "state_mutated": eff.state_mutated if eff else False,
                    "details": {
                        "execution_id": ex.id,
                        "decision_id": ex.decision_id,
                        "execution_status": ex.execution_status,
                        "reason_code": dec.reason_code if dec else None,
                        "state_diff_summary": eff.state_diff_summary if eff else {},
                    },
                }
            )

        for ap in (
            db.query(ApprovalRequest)
            .filter(ApprovalRequest.organization_id == organization_id, ApprovalRequest.task_id == task_id)
            .all()
        ):
            frames.append(
                {
                    "timestamp": ap.created_at.isoformat(),
                    "event_kind": "HITL_APPROVAL",
                    "actor": agents.get(ap.agent_id, ap.agent_id),
                    "status": ap.status,
                    "summary": f"HITL {ap.action} on {ap.resource}",
                    "before_state_hash": None,
                    "after_state_hash": None,
                    "state_mutated": False,
                    "details": {"approval_id": ap.id, "override_signature": ap.override_signature},
                }
            )

        for al in (
            db.query(SecurityAlert)
            .filter(SecurityAlert.organization_id == organization_id, SecurityAlert.task_id == task_id)
            .all()
        ):
            frames.append(
                {
                    "timestamp": al.created_at.isoformat(),
                    "event_kind": "SECURITY_ALERT",
                    "actor": al.classification,
                    "status": al.severity,
                    "summary": al.description,
                    "before_state_hash": None,
                    "after_state_hash": None,
                    "state_mutated": False,
                    "details": {"alert_id": al.id, "alert_status": al.status},
                }
            )

        frames.sort(key=lambda x: x["timestamp"])
        for idx, fr in enumerate(frames, start=1):
            fr["step_index"] = idx

        return {
            "task": {
                "id": task.id,
                "title": task.title,
                "purpose": task.purpose,
                "status": task.status,
                "created_at": task.created_at.isoformat(),
            },
            "total_frames": len(frames),
            "timeline": frames,
        }

    @staticmethod
    def replay_what_if(
        db: Session,
        organization_id: str,
        task_id: str,
        candidate_policy_id: str | None = None,
        candidate_policy_definition: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        task = TaskService.get_task(db, organization_id, task_id)
        agents = {a.id: a.name for a in db.query(Agent).filter(Agent.organization_id == organization_id).all()}

        if candidate_policy_id:
            pol = db.query(Policy).filter(Policy.id == candidate_policy_id).first()
            if not pol:
                raise ResourceNotFoundError(f"Candidate Policy {candidate_policy_id} not found")
            if pol.organization_id != organization_id:
                raise TenantIsolationError("Cross-tenant policy replay denied")
            policy_def = {**DEFAULT_POLICY_DEFINITION, **pol.policy_definition}
            policy_label = f"{pol.name}:v{pol.version}"
        elif candidate_policy_definition is not None:
            policy_def = {**DEFAULT_POLICY_DEFINITION, **candidate_policy_definition}
            policy_label = "custom-what-if-draft"
        else:
            active = PolicyService.get_active_policy(db, organization_id)
            policy_def = {**DEFAULT_POLICY_DEFINITION, **active.policy_definition}
            policy_label = f"{active.name}:v{active.version}"

        decisions = (
            db.query(PolicyDecision)
            .filter(PolicyDecision.organization_id == organization_id, PolicyDecision.task_id == task_id)
            .order_by(PolicyDecision.created_at.asc())
            .all()
        )
        execs_by_dec = {
            ex.decision_id: ex
            for ex in db.query(ExecutionEvent)
            .filter(ExecutionEvent.organization_id == organization_id, ExecutionEvent.task_id == task_id)
            .all()
        }
        effects_by_exec = {
            ef.execution_event_id: ef
            for ef in db.query(EffectRecord)
            .filter(EffectRecord.organization_id == organization_id)
            .all()
        }

        evaluator = DeterministicPolicyEvaluator()
        replayed_steps: list[dict[str, Any]] = []
        prevented_count = 0

        for idx, dec in enumerate(decisions, start=1):
            ex = execs_by_dec.get(dec.id)
            eff = effects_by_exec.get(ex.id) if ex else None
            orig_mutated = eff.state_mutated if eff else False

            # Counterfactual evaluation in pure read-only isolation
            what_if_res = evaluator.evaluate(
                db,
                AuthorizationRequest(
                    organization_id=organization_id,
                    task_id=task_id,
                    agent_id=dec.principal_agent_id,
                    action=dec.action,
                    resource=dec.resource,
                    capability_id=dec.capability_id,
                    dry_run=True,
                    ignore_consumed_nonce=(dec.decision == "ALLOW"),
                ),
                policy_def,
            )

            if dec.decision == "ALLOW" and what_if_res.decision in ("DENY", "REQUIRE_APPROVAL"):
                status_tag = "PREVENTED_BY_WHAT_IF"
                prevented_count += 1
            elif dec.decision != "ALLOW" and what_if_res.decision != "ALLOW":
                status_tag = "UNCHANGED_BLOCKED"
            elif dec.decision == "ALLOW" and what_if_res.decision == "ALLOW":
                status_tag = "UNCHANGED_ALLOWED"
            else:
                status_tag = "RELAXED_BY_WHAT_IF"

            replayed_steps.append(
                {
                    "step": idx,
                    "agent_id": dec.principal_agent_id,
                    "agent_name": agents.get(dec.principal_agent_id, dec.principal_agent_id),
                    "action": dec.action,
                    "resource": dec.resource,
                    "original_decision": dec.decision,
                    "original_reason_code": dec.reason_code,
                    "original_state_mutated": orig_mutated,
                    "what_if_decision": what_if_res.decision,
                    "what_if_reason_code": what_if_res.reason_code,
                    "what_if_reason_detail": what_if_res.reason_detail,
                    "counterfactual_status": status_tag,
                }
            )

        return {
            "task_id": task.id,
            "task_title": task.title,
            "candidate_policy": policy_label,
            "dry_run_isolated": True,
            "total_steps": len(replayed_steps),
            "prevented_by_what_if_count": prevented_count,
            "steps": replayed_steps,
        }

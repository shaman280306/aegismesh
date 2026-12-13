"""Authorization Gateway orchestrating policy evaluation, nonce consumption, audit logging, and alerts."""

import threading

from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.database.models import Agent, Capability, PolicyDecision, SecurityAlert, Task
from app.delegation.service import DelegationService
from app.policies.engine import AuthorizationRequest, DeterministicPolicyEvaluator, PolicyEvaluationResult
from app.policies.service import PolicyService

_AUTHZ_LOCK = threading.RLock()


class AuthorizationService:
    _evaluator = DeterministicPolicyEvaluator()

    @classmethod
    def authorize(
        cls,
        db: Session,
        organization_id: str,
        task_id: str,
        agent_id: str,
        action: str,
        resource: str,
        capability_id: str | None = None,
        consume_nonce: bool = True,
    ) -> tuple[PolicyDecision | None, PolicyEvaluationResult]:
        with _AUTHZ_LOCK:
            active_policy = PolicyService.get_active_policy(db, organization_id)
            req = AuthorizationRequest(
                organization_id=organization_id,
                task_id=task_id,
                agent_id=agent_id,
                action=action,
                resource=resource,
                capability_id=capability_id,
            )
            result = cls._evaluator.evaluate(db, req, active_policy.policy_definition)

            # Atomic capability use-count consumption before committing ALLOW
            if result.decision == "ALLOW" and consume_nonce and result.capability_id:
                updated = (
                    db.query(Capability)
                    .filter(
                        Capability.id == result.capability_id,
                        Capability.uses_count < Capability.max_uses,
                    )
                    .update({Capability.uses_count: Capability.uses_count + 1}, synchronize_session=False)
                )
                if updated == 0:
                    result = PolicyEvaluationResult(
                        decision="DENY",
                        reason_code="DENY_REPLAY_DETECTED",
                        reason_detail="Concurrent or exhausted capability nonce rejected atomically",
                        violated_rules=["DENY_REPLAY_DETECTED"],
                        capability_id=result.capability_id,
                        delegation_id=result.delegation_id,
                        provenance_summary=result.provenance_summary,
                        latency_ms=result.latency_ms,
                        stage_latencies_ms=result.stage_latencies_ms,
                    )
                else:
                    cap = db.query(Capability).filter(Capability.id == result.capability_id).first()
                    if cap:
                        db.refresh(cap)
                        if cap.uses_count >= cap.max_uses:
                            DelegationService.mark_nonce_consumed(db, cap)

            # Only persist FK-bound PolicyDecision when task & agent rows exist
            task_exists = db.query(Task.id).filter(Task.id == task_id).first() is not None
            agent_exists = db.query(Agent.id).filter(Agent.id == agent_id).first() is not None

            decision_record: PolicyDecision | None = None
            if task_exists and agent_exists:
                decision_record = HashChainService.append_record(
                    db,
                    PolicyDecision,
                    organization_id=organization_id,
                    task_id=task_id,
                    principal_agent_id=agent_id,
                    capability_id=result.capability_id,
                    action=action,
                    resource=resource,
                    provenance_summary=result.provenance_summary,
                    decision=result.decision,
                    reason_code=result.reason_code,
                    reason_detail=result.reason_detail,
                    latency_ms=result.latency_ms,
                )

                # Emit security alerts automatically on critical/high violations
                if result.decision == "DENY":
                    classification = "ANOMALOUS_BEHAVIOR"
                    severity = "HIGH"
                    if "DENY_TAINTED_PROVENANCE" in result.violated_rules:
                        classification = "PROMPT_INJECTION_PROPAGATION"
                        severity = "CRITICAL"
                    elif "DENY_REPLAY_DETECTED" in result.violated_rules:
                        classification = "REPLAY_ATTACK"
                        severity = "HIGH"
                    elif "DENY_SIGNATURE_INVALID" in result.violated_rules:
                        classification = "SIGNATURE_TAMPERING"
                        severity = "CRITICAL"
                    elif "DENY_ACTION_SCOPE" in result.violated_rules or "DENY_RESOURCE_SCOPE" in result.violated_rules or "DENY_PATH_TRAVERSAL" in result.violated_rules:
                        classification = "PRIVILEGE_ESCALATION"
                        severity = "CRITICAL" if result.provenance_summary.get("has_tainted_injection") else "HIGH"

                    db.add(
                        SecurityAlert(
                            organization_id=organization_id,
                            task_id=task_id if task_exists else None,
                            event_id=decision_record.id,
                            severity=severity,
                            classification=classification,
                            description=f"[{result.reason_code}] {result.reason_detail}",
                            status="OPEN",
                        )
                    )

                db.commit()
                db.refresh(decision_record)

            return decision_record, result

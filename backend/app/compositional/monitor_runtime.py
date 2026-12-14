"""Compositional Security Runtime orchestrating validation, budgets, LTL monitor, and containment."""

from __future__ import annotations

from datetime import datetime, timezone
import threading
from typing import Any

from sqlalchemy.orm import Session

from app.compositional.budget_engine import BudgetEvaluationResult, WorkflowBudgetEngine
from app.compositional.containment_controller import CompositionalContainmentController
from app.compositional.event_model import (
    CanonicalCompositionalEvent,
    CompositionalEventValidationError,
    compute_compositional_event_hash,
    validate_and_normalize_event,
)
from app.compositional.invariant_registry import TemporalInvariantRegistry
from app.compositional.temporal_monitor import MonitorViolationFinding, TemporalSecurityMonitor
from app.compositional.violation_classifier import pick_highest_severity, pick_strictest_enforcement
from app.database.base import new_uuid
from app.database.models import (
    Agent,
    Capability,
    CompositionalEvent,
    SecurityAlert,
    Task,
    TemporalMonitorViolation,
)


_RUNTIME_LOCK = threading.RLock()


class CompositionalSecurityRuntime:
    """Single deterministic runtime gateway for compositional monitoring & cross-agent budgets."""

    @staticmethod
    def _history_dicts(rows: list[CompositionalEvent]) -> list[dict[str, Any]]:
        return [
            {
                "id": r.id,
                "event_id": r.id,
                "task_id": r.task_id,
                "organization_id": r.organization_id,
                "agent_id": r.agent_id,
                "parent_agent_id": r.parent_agent_id,
                "seq_index": r.seq_index,
                "timestamp": r.event_timestamp,
                "action": r.action,
                "resource": r.resource,
                "provenance_label": r.provenance_label,
                "capability_id": r.capability_id,
                "policy_decision": r.policy_decision,
                "effect_reference": r.effect_reference,
                "correlation_id": r.correlation_id,
                "delegation_depth": r.delegation_depth,
                "estimated_tokens": r.estimated_tokens,
                "resource_units": r.resource_units,
                "metadata_json": r.metadata_json,
            }
            for r in rows
        ]

    @classmethod
    def evaluate_step(
        cls,
        db: Session,
        raw_event: CanonicalCompositionalEvent | dict[str, Any],
        *,
        strict_ordering: bool = True,
        enforce_budget: bool = True,
        budget_policy_id: str | None = None,
        enforce_ltl: bool = True,
        apply_containment: bool = True,
        commit_changes: bool = True,
    ) -> dict[str, Any]:
        """Validate event, check fail-closed state, consume shared budget, evaluate LTL rules, and persist."""
        with _RUNTIME_LOCK:
            return cls._evaluate_step_locked(
                db,
                raw_event,
                strict_ordering=strict_ordering,
                enforce_budget=enforce_budget,
                budget_policy_id=budget_policy_id,
                enforce_ltl=enforce_ltl,
                apply_containment=apply_containment,
                commit_changes=commit_changes,
            )

    @classmethod
    def _evaluate_step_locked(
        cls,
        db: Session,
        raw_event: CanonicalCompositionalEvent | dict[str, Any],
        *,
        strict_ordering: bool = True,
        enforce_budget: bool = True,
        budget_policy_id: str | None = None,
        enforce_ltl: bool = True,
        apply_containment: bool = True,
        commit_changes: bool = True,
    ) -> dict[str, Any]:
        org_id = str(raw_event.organization_id if isinstance(raw_event, CanonicalCompositionalEvent) else raw_event.get("organization_id", ""))
        task_id = str(raw_event.task_id if isinstance(raw_event, CanonicalCompositionalEvent) else raw_event.get("task_id", ""))
        agent_id = str(raw_event.agent_id if isinstance(raw_event, CanonicalCompositionalEvent) else raw_event.get("agent_id", ""))

        # Fail-closed entity & tenant isolation check before reading history
        task = db.query(Task).filter(Task.id == task_id).first() if task_id else None
        agent = db.query(Agent).filter(Agent.id == agent_id).first() if agent_id else None
        if not task or not agent or not org_id:
            return {
                "decision": "DENY",
                "reason_code": "DENY_MONITOR_ENTITY_MISSING",
                "reason_detail": "Missing or unknown organization/task/agent; compositional monitor fails closed",
                "event_id": None,
                "violations": [],
                "budget": None,
                "containment": None,
            }
        if task.organization_id != org_id or agent.organization_id != org_id:
            return {
                "decision": "DENY",
                "reason_code": "DENY_TENANT_ISOLATION",
                "reason_detail": "Cross-organization compositional event rejected",
                "event_id": None,
                "violations": [],
                "budget": None,
                "containment": None,
            }

        prior_rows = (
            db.query(CompositionalEvent)
            .filter(
                CompositionalEvent.organization_id == org_id,
                CompositionalEvent.task_id == task_id,
            )
            .order_by(CompositionalEvent.seq_index.asc())
            .all()
        )
        latest_ts = prior_rows[-1].event_timestamp if prior_rows else None

        # 1. Fail-closed canonical event & ordering validation
        try:
            ev = validate_and_normalize_event(
                raw_event,
                existing_count=len(prior_rows),
                latest_timestamp=latest_ts,
                strict_ordering=strict_ordering,
            )
        except CompositionalEventValidationError as exc:
            db.add(
                SecurityAlert(
                    organization_id=org_id,
                    task_id=task.id,
                    severity="HIGH",
                    classification="MALFORMED_OR_OUT_OF_ORDER_EVENT",
                    description=f"[{exc.reason_code}] {exc}",
                    status="OPEN",
                )
            )
            if commit_changes:
                db.commit()
            else:
                db.flush()
            return {
                "decision": "DENY",
                "reason_code": exc.reason_code,
                "reason_detail": str(exc),
                "event_id": None,
                "violations": [{"rule_id": "COMP-VAL-01", "violation_class": "MALFORMED_OR_OUT_OF_ORDER_EVENT", "explanation": str(exc)}],
                "budget": None,
                "containment": {"enforcement_action": "DENY", "agent_status": agent.status, "task_status": task.status},
            }

        # Fail closed if task already paused by compositional guard or agent already quarantined/revoked
        if task.status == "PAUSED":
            return {
                "decision": "DENY",
                "reason_code": "DENY_TASK_PAUSED",
                "reason_detail": "Task execution is PAUSED by compositional containment",
                "event_id": None,
                "violations": [],
                "budget": None,
                "containment": {"enforcement_action": "PAUSE_TASK", "agent_status": agent.status, "task_status": task.status},
            }
        if agent.status != "ACTIVE" and ev.policy_decision != "DENY":
            return {
                "decision": "DENY",
                "reason_code": f"DENY_AGENT_{agent.status}",
                "reason_detail": f"Agent '{agent.name}' status is {agent.status}",
                "event_id": None,
                "violations": [],
                "budget": None,
                "containment": {"enforcement_action": "QUARANTINE_AGENT" if agent.status == "QUARANTINED" else "DENY", "agent_status": agent.status, "task_status": task.status},
            }

        # 2. Atomic cross-agent budget check & consumption
        budget_res: BudgetEvaluationResult | None = None
        if enforce_budget and ev.policy_decision != "DENY":
            budget_res = WorkflowBudgetEngine.check_and_consume(
                db=db,
                organization_id=org_id,
                task_id=task.id,
                agent_id=agent.id,
                action=ev.action,
                resource=ev.resource,
                parent_agent_id=ev.parent_agent_id,
                delegation_depth=ev.delegation_depth,
                resource_units=ev.resource_units,
                estimated_tokens=ev.estimated_tokens,
                budget_policy_id=budget_policy_id,
                commit_record=False,
            )

        # 3. Finite-trace LTL compositional evaluation
        findings: list[MonitorViolationFinding] = []
        if enforce_ltl:
            try:
                rule_rows = TemporalInvariantRegistry.ensure_default_rules(db, org_id)
                rule_map = {
                    r.rule_id: {
                        "severity": r.severity,
                        "enforcement_action": r.enforcement_action,
                        "is_enabled": r.is_enabled,
                        "rule_params": r.rule_params,
                    }
                    for r in rule_rows
                }
                rev_agents = {
                    a.id
                    for a in db.query(Agent).filter(Agent.organization_id == org_id, Agent.status != "ACTIVE").all()
                }
                rev_caps = {
                    c.id
                    for c in db.query(Capability).filter(Capability.organization_id == org_id, Capability.is_revoked.is_(True)).all()
                }
                prior_budget_exhausted = any(
                    (r.metadata_json or {}).get("budget_exhausted") or r.policy_decision == "DENY_BUDGET_EXCEEDED"
                    for r in prior_rows
                )
                candidate_id = ev.event_id or new_uuid()
                ev.event_id = candidate_id
                candidate_dict = {
                    "id": candidate_id,
                    "event_id": candidate_id,
                    "task_id": ev.task_id,
                    "organization_id": ev.organization_id,
                    "agent_id": ev.agent_id,
                    "parent_agent_id": ev.parent_agent_id,
                    "seq_index": ev.seq_index,
                    "timestamp": ev.timestamp,
                    "action": ev.action,
                    "resource": ev.resource,
                    "provenance_label": ev.provenance_label,
                    "capability_id": ev.capability_id,
                    "policy_decision": "DENY" if (budget_res and budget_res.decision != "ALLOW") else ev.policy_decision,
                    "effect_reference": ev.effect_reference,
                    "correlation_id": ev.correlation_id,
                    "delegation_depth": ev.delegation_depth,
                    "estimated_tokens": ev.estimated_tokens,
                    "resource_units": ev.resource_units,
                    "metadata_json": {
                        **(ev.metadata_json or {}),
                        **({"budget_exhausted": True} if (budget_res and budget_res.decision != "ALLOW") else {}),
                    },
                }
                findings = TemporalSecurityMonitor.evaluate_trace(
                    history=cls._history_dicts(prior_rows),
                    candidate=candidate_dict,
                    enabled_rules=rule_map,
                    revoked_agent_ids=rev_agents,
                    revoked_cap_ids=rev_caps,
                    budget_exhausted_prior=prior_budget_exhausted,
                )
            except Exception as exc:
                findings = [
                    MonitorViolationFinding(
                        rule_id="COMP-SYS-FAIL",
                        violation_class="MONITOR_UNAVAILABLE",
                        severity="CRITICAL",
                        enforcement_action="DENY",
                        causal_chain_ids=[],
                        explanation=f"Temporal monitor failed closed: {exc}",
                    )
                ]

        # Combine deterministic budget breach + temporal monitor findings
        all_actions: list[str] = []
        all_severities: list[str] = []
        reason_codes: list[str] = []
        details: list[str] = []

        if budget_res and budget_res.decision != "ALLOW":
            all_actions.append("DENY")
            all_severities.append("HIGH")
            reason_codes.append(budget_res.reason_code)
            details.append(budget_res.reason_detail)
            findings.append(
                MonitorViolationFinding(
                    rule_id="COMP-LTL-03",
                    violation_class="BUDGET_EXHAUSTION",
                    severity="HIGH",
                    enforcement_action="DENY",
                    causal_chain_ids=[ev.event_id or "curr"],
                    explanation=budget_res.reason_detail,
                    evidence=budget_res.metrics,
                )
            )

        for f in findings:
            all_actions.append(f.enforcement_action)
            all_severities.append(f.severity)
            reason_codes.append(f.rule_id)
            details.append(f.explanation)

        final_enforcement = pick_strictest_enforcement(all_actions) if all_actions else "ALLOW"
        if ev.policy_decision == "DENY" and final_enforcement == "ALLOW":
            final_decision = "DENY"
        elif final_enforcement == "ALLOW":
            final_decision = ev.policy_decision if ev.policy_decision != "PENDING" else "ALLOW"
        elif final_enforcement == "REQUIRE_APPROVAL":
            final_decision = "REQUIRE_APPROVAL"
        else:
            final_decision = "DENY"

        ev.policy_decision = final_decision if ev.policy_decision != "DENY" else "DENY"
        event_id = ev.event_id or new_uuid()
        ev_row = CompositionalEvent(
            id=event_id,
            organization_id=org_id,
            task_id=task.id,
            agent_id=agent.id,
            parent_agent_id=ev.parent_agent_id,
            seq_index=ev.seq_index if ev.seq_index is not None else len(prior_rows),
            event_timestamp=ev.timestamp,
            action=ev.action,
            resource=ev.resource,
            provenance_label=ev.provenance_label,
            capability_id=ev.capability_id,
            policy_decision=ev.policy_decision,
            effect_reference=ev.effect_reference,
            correlation_id=ev.correlation_id or f"corr-{task.id[:12]}-{len(prior_rows)}",
            delegation_depth=ev.delegation_depth,
            estimated_tokens=ev.estimated_tokens,
            resource_units=ev.resource_units,
            metadata_json=ev.metadata_json,
            record_hash=compute_compositional_event_hash(ev),
        )
        db.add(ev_row)
        db.flush()

        persisted_violations: list[dict[str, Any]] = []
        for f in findings:
            v_row = TemporalMonitorViolation(
                organization_id=org_id,
                task_id=task.id,
                rule_id=f.rule_id,
                violation_class=f.violation_class,
                trigger_event_id=ev_row.id,
                agent_id=agent.id,
                severity=f.severity,
                enforcement_action=f.enforcement_action,
                causal_chain_ids=f.causal_chain_ids,
                explanation=f.explanation,
                evidence_json=f.evidence,
            )
            db.add(v_row)
            db.flush()
            persisted_violations.append(
                {
                    "id": v_row.id,
                    "rule_id": v_row.rule_id,
                    "violation_class": v_row.violation_class,
                    "severity": v_row.severity,
                    "enforcement_action": v_row.enforcement_action,
                    "causal_chain_ids": v_row.causal_chain_ids,
                    "explanation": v_row.explanation,
                }
            )

        containment_out = None
        if apply_containment and final_enforcement != "ALLOW":
            containment_out = CompositionalContainmentController.apply_containment(
                db=db,
                organization_id=org_id,
                task=task,
                agent=agent,
                enforcement_action=final_enforcement,
                severity=pick_highest_severity(all_severities),
                reason_code="+".join(dict.fromkeys(reason_codes)) or "DENY_COMPOSITIONAL_POLICY",
                explanation="; ".join(details),
            )

        if commit_changes:
            db.commit()
            db.refresh(ev_row)
        else:
            db.flush()

        return {
            "decision": final_decision,
            "enforcement_action": final_enforcement,
            "reason_code": "+".join(dict.fromkeys(reason_codes)) if reason_codes else "ALLOW_COMPOSITIONAL_VERIFIED",
            "reason_detail": "; ".join(details) if details else "Compositional LTL invariants and shared budgets satisfied",
            "event_id": ev_row.id,
            "seq_index": ev_row.seq_index,
            "record_hash": ev_row.record_hash,
            "violations": persisted_violations,
            "budget": (
                {
                    "decision": budget_res.decision,
                    "reason_code": budget_res.reason_code,
                    "reason_detail": budget_res.reason_detail,
                    "policy_id": budget_res.policy_id,
                    "policy_name": budget_res.policy_name,
                    "metrics": budget_res.metrics,
                }
                if budget_res
                else None
            ),
            "containment": containment_out,
        }

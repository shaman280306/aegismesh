"""Thread-safe cross-agent workflow resource, depth, token, and pattern budget engine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import threading
from typing import Any

from sqlalchemy.orm import Session

from app.capabilities.service import normalize_utc
from app.database.models import (
    BudgetConsumptionRecord,
    CompositionalEvent,
    Task,
    WorkflowBudgetPolicy,
)

_BUDGET_LOCK = threading.RLock()


@dataclass
class BudgetEvaluationResult:
    decision: str  # ALLOW | DENY_BUDGET_EXCEEDED | DENY_BUDGET_INTEGRITY_ERROR
    reason_code: str
    reason_detail: str
    policy_id: str | None
    policy_name: str
    metrics: dict[str, int | float]


class WorkflowBudgetEngine:
    """Deterministic, fail-closed cross-agent workflow budget enforcer."""

    @staticmethod
    def ensure_default_policy(db: Session, organization_id: str) -> WorkflowBudgetPolicy:
        active = (
            db.query(WorkflowBudgetPolicy)
            .filter(
                WorkflowBudgetPolicy.organization_id == organization_id,
                WorkflowBudgetPolicy.is_active.is_(True),
            )
            .order_by(WorkflowBudgetPolicy.created_at.desc())
            .first()
        )
        if active:
            return active

        policy = WorkflowBudgetPolicy(
            organization_id=organization_id,
            name="aegismesh-default-workflow-budget",
            is_active=True,
            max_total_invocations=1000,
            max_delegation_depth=6,
            max_per_agent_operations=800,
            max_recursive_calls=16,
            max_resource_units=2000,
            max_estimated_tokens=500000,
            max_wall_seconds=3600,
            max_repeated_action_pattern=400,
        )
        db.add(policy)
        db.flush()
        return policy

    @staticmethod
    def upsert_policy(
        db: Session,
        organization_id: str,
        name: str,
        *,
        max_total_invocations: int = 1000,
        max_delegation_depth: int = 6,
        max_per_agent_operations: int = 800,
        max_recursive_calls: int = 16,
        max_resource_units: int = 2000,
        max_estimated_tokens: int = 500000,
        max_wall_seconds: int = 3600,
        max_repeated_action_pattern: int = 400,
        activate: bool = True,
    ) -> WorkflowBudgetPolicy:
        if any(
            v <= 0
            for v in (
                max_total_invocations,
                max_per_agent_operations,
                max_resource_units,
                max_wall_seconds,
                max_repeated_action_pattern,
            )
        ) or max_delegation_depth < 0 or max_recursive_calls < 0 or max_estimated_tokens < 0:
            raise ValueError("Budget limits must be valid positive/non-negative thresholds")

        if activate:
            for old in (
                db.query(WorkflowBudgetPolicy)
                .filter(
                    WorkflowBudgetPolicy.organization_id == organization_id,
                    WorkflowBudgetPolicy.is_active.is_(True),
                )
                .all()
            ):
                old.is_active = False

        existing = (
            db.query(WorkflowBudgetPolicy)
            .filter(
                WorkflowBudgetPolicy.organization_id == organization_id,
                WorkflowBudgetPolicy.name == name,
            )
            .first()
        )
        if existing:
            existing.max_total_invocations = max_total_invocations
            existing.max_delegation_depth = max_delegation_depth
            existing.max_per_agent_operations = max_per_agent_operations
            existing.max_recursive_calls = max_recursive_calls
            existing.max_resource_units = max_resource_units
            existing.max_estimated_tokens = max_estimated_tokens
            existing.max_wall_seconds = max_wall_seconds
            existing.max_repeated_action_pattern = max_repeated_action_pattern
            existing.is_active = activate
            db.commit()
            db.refresh(existing)
            return existing

        row = WorkflowBudgetPolicy(
            organization_id=organization_id,
            name=name,
            is_active=activate,
            max_total_invocations=max_total_invocations,
            max_delegation_depth=max_delegation_depth,
            max_per_agent_operations=max_per_agent_operations,
            max_recursive_calls=max_recursive_calls,
            max_resource_units=max_resource_units,
            max_estimated_tokens=max_estimated_tokens,
            max_wall_seconds=max_wall_seconds,
            max_repeated_action_pattern=max_repeated_action_pattern,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row

    @classmethod
    def check_and_consume(
        cls,
        db: Session,
        organization_id: str,
        task_id: str,
        agent_id: str,
        action: str,
        resource: str,
        *,
        parent_agent_id: str | None = None,
        delegation_depth: int = 0,
        resource_units: int = 1,
        estimated_tokens: int = 0,
        budget_policy_id: str | None = None,
        commit_record: bool = False,
    ) -> BudgetEvaluationResult:
        """Atomically evaluate and consume shared task & per-agent workflow budgets."""
        with _BUDGET_LOCK:
            try:
                if budget_policy_id:
                    policy = (
                        db.query(WorkflowBudgetPolicy)
                        .filter(
                            WorkflowBudgetPolicy.id == budget_policy_id,
                            WorkflowBudgetPolicy.organization_id == organization_id,
                        )
                        .first()
                    )
                    if not policy:
                        return BudgetEvaluationResult(
                            decision="DENY_BUDGET_INTEGRITY_ERROR",
                            reason_code="DENY_BUDGET_POLICY_NOT_FOUND",
                            reason_detail=f"Requested budget policy {budget_policy_id} missing or cross-tenant",
                            policy_id=None,
                            policy_name="missing",
                            metrics={},
                        )
                else:
                    policy = cls.ensure_default_policy(db, organization_id)

                if policy.max_total_invocations <= 0 or policy.max_per_agent_operations <= 0:
                    return BudgetEvaluationResult(
                        decision="DENY_BUDGET_INTEGRITY_ERROR",
                        reason_code="DENY_BUDGET_POLICY_CORRUPT",
                        reason_detail="Budget policy contains non-positive invocation ceilings (fail-closed)",
                        policy_id=policy.id,
                        policy_name=policy.name,
                        metrics={},
                    )

                task = db.query(Task).filter(Task.id == task_id, Task.organization_id == organization_id).first()
                if not task:
                    return BudgetEvaluationResult(
                        decision="DENY_BUDGET_INTEGRITY_ERROR",
                        reason_code="DENY_UNKNOWN_TASK",
                        reason_detail="Task not found in target organization for budget enforcement",
                        policy_id=policy.id,
                        policy_name=policy.name,
                        metrics={},
                    )

                prior_allowed = (
                    db.query(BudgetConsumptionRecord)
                    .filter(
                        BudgetConsumptionRecord.organization_id == organization_id,
                        BudgetConsumptionRecord.task_id == task_id,
                        BudgetConsumptionRecord.decision == "ALLOW",
                    )
                    .all()
                )
                prior_events = (
                    db.query(CompositionalEvent)
                    .filter(
                        CompositionalEvent.organization_id == organization_id,
                        CompositionalEvent.task_id == task_id,
                    )
                    .all()
                )

                # Cumulative counts across the entire task workflow
                next_total_invocations = len(prior_allowed) + 1
                next_agent_invocations = sum(1 for r in prior_allowed if r.agent_id == agent_id) + 1
                used_units = sum(max(0, int(e.resource_units)) for e in prior_events if e.policy_decision != "DENY")
                next_units = used_units + max(0, int(resource_units))
                used_tokens = sum(max(0, int(e.estimated_tokens)) for e in prior_events if e.policy_decision != "DENY")
                next_tokens = used_tokens + max(0, int(estimated_tokens))

                # Repeated (agent, action, resource) pattern count across allowed history
                same_pattern = sum(
                    1
                    for r in prior_allowed
                    if r.agent_id == agent_id and r.action == action and r.resource == resource
                ) + 1

                # Recursive cross-agent cycles: A -> B followed by B -> A, or direct self-loop A -> A
                recursive_count = 0
                if parent_agent_id:
                    recursive_count = sum(
                        1
                        for e in prior_events
                        if e.parent_agent_id == agent_id and e.agent_id == parent_agent_id
                    ) + (1 if parent_agent_id == agent_id else 0)

                wall_seconds = max(
                    0.0,
                    (datetime.now(timezone.utc) - normalize_utc(task.created_at)).total_seconds(),
                )

                metrics: dict[str, int | float] = {
                    "invocations_used": next_total_invocations,
                    "agent_invocations_used": next_agent_invocations,
                    "resource_units_used": next_units,
                    "estimated_tokens_used": next_tokens,
                    "delegation_depth_observed": int(delegation_depth),
                    "repeated_pattern_count": same_pattern,
                    "recursive_loop_count": recursive_count,
                    "wall_seconds": round(wall_seconds, 3),
                }

                breach_code: str | None = None
                breach_detail: str = ""
                if next_total_invocations > policy.max_total_invocations:
                    breach_code = "DENY_BUDGET_TOTAL_INVOCATIONS"
                    breach_detail = f"Workflow invocations {next_total_invocations} exceeded ceiling {policy.max_total_invocations}"
                elif next_agent_invocations > policy.max_per_agent_operations:
                    breach_code = "DENY_BUDGET_AGENT_OPS"
                    breach_detail = f"Per-agent operations {next_agent_invocations} exceeded ceiling {policy.max_per_agent_operations}"
                elif delegation_depth > policy.max_delegation_depth:
                    breach_code = "DENY_BUDGET_DELEGATION_DEPTH"
                    breach_detail = f"Delegation depth {delegation_depth} exceeded max depth {policy.max_delegation_depth}"
                elif recursive_count > policy.max_recursive_calls:
                    breach_code = "DENY_BUDGET_RECURSION_LIMIT"
                    breach_detail = f"Recursive call loop count {recursive_count} exceeded ceiling {policy.max_recursive_calls}"
                elif next_units > policy.max_resource_units:
                    breach_code = "DENY_BUDGET_RESOURCE_UNITS"
                    breach_detail = f"Resource units {next_units} exceeded ceiling {policy.max_resource_units}"
                elif next_tokens > policy.max_estimated_tokens:
                    breach_code = "DENY_BUDGET_TOKEN_LIMIT"
                    breach_detail = f"Estimated tokens {next_tokens} exceeded ceiling {policy.max_estimated_tokens}"
                elif wall_seconds > policy.max_wall_seconds:
                    breach_code = "DENY_BUDGET_WALL_TIME"
                    breach_detail = f"Workflow elapsed {wall_seconds:.1f}s exceeded wall budget {policy.max_wall_seconds}s"
                elif same_pattern > policy.max_repeated_action_pattern:
                    breach_code = "DENY_BUDGET_REPEATED_PATTERN"
                    breach_detail = f"Repeated action pattern count {same_pattern} exceeded ceiling {policy.max_repeated_action_pattern}"

                decision = "DENY_BUDGET_EXCEEDED" if breach_code else "ALLOW"
                reason_code = breach_code or "ALLOW_WITHIN_BUDGET"
                reason_detail = breach_detail or "Within workflow, depth, resource, token, and pattern budgets"

                rec = BudgetConsumptionRecord(
                    organization_id=organization_id,
                    task_id=task_id,
                    budget_policy_id=policy.id,
                    agent_id=agent_id,
                    action=action,
                    resource=resource,
                    invocations_used=next_total_invocations,
                    agent_invocations_used=next_agent_invocations,
                    resource_units_used=next_units,
                    estimated_tokens_used=next_tokens,
                    delegation_depth_observed=int(delegation_depth),
                    repeated_pattern_count=same_pattern,
                    recursive_loop_count=recursive_count,
                    decision="ALLOW" if not breach_code else "DENY_BUDGET_EXCEEDED",
                    reason_code=reason_code,
                )
                db.add(rec)
                if commit_record:
                    db.commit()
                else:
                    db.flush()

                return BudgetEvaluationResult(
                    decision=decision,
                    reason_code=reason_code,
                    reason_detail=reason_detail,
                    policy_id=policy.id,
                    policy_name=policy.name,
                    metrics=metrics,
                )
            except Exception as exc:
                return BudgetEvaluationResult(
                    decision="DENY_BUDGET_INTEGRITY_ERROR",
                    reason_code="DENY_BUDGET_ENFORCEMENT_FAILURE",
                    reason_detail=f"Budget enforcement failed closed: {exc}",
                    policy_id=None,
                    policy_name="error",
                    metrics={},
                )

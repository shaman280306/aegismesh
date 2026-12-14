"""V7 Milestone 1 Compositional Security, Temporal Monitor & Shared Workflow Budget APIs."""

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.compositional.budget_engine import WorkflowBudgetEngine
from app.compositional.causal_trace import CausalTraceBuilder
from app.compositional.invariant_registry import TemporalInvariantRegistry
from app.compositional.monitor_runtime import CompositionalSecurityRuntime
from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.database.models import BudgetConsumptionRecord, TemporalMonitorViolation, WorkflowBudgetPolicy
from app.database.session import get_db

router = APIRouter(prefix="/compositional", tags=["compositional-v7"])


class CompositionalEvaluateRequest(BaseModel):
    organization_id: str
    task_id: str
    agent_id: str
    parent_agent_id: str | None = None
    action: str
    resource: str
    provenance_label: str = "UNSPECIFIED"
    capability_id: str | None = None
    policy_decision: str = "PENDING"
    effect_reference: str | None = None
    correlation_id: str | None = None
    delegation_depth: int = 0
    estimated_tokens: int = 0
    resource_units: int = 1
    seq_index: int | None = None
    timestamp: datetime | None = None
    strict_ordering: bool = True
    budget_policy_id: str | None = None
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class BudgetPolicyUpsertRequest(BaseModel):
    organization_id: str
    name: str
    max_total_invocations: int = 1000
    max_delegation_depth: int = 6
    max_per_agent_operations: int = 800
    max_recursive_calls: int = 16
    max_resource_units: int = 2000
    max_estimated_tokens: int = 500000
    max_wall_seconds: int = 3600
    max_repeated_action_pattern: int = 400
    activate: bool = True


@router.post("/evaluate")
def evaluate_compositional_event(
    payload: CompositionalEvaluateRequest,
    db: Session = Depends(get_db),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
) -> dict[str, Any]:
    assert_org_access(actor, payload.organization_id)
    raw: dict[str, Any] = payload.model_dump(exclude={"strict_ordering", "budget_policy_id"}, exclude_none=True)
    return CompositionalSecurityRuntime.evaluate_step(
        db,
        raw,
        strict_ordering=payload.strict_ordering,
        budget_policy_id=payload.budget_policy_id,
        commit_changes=True,
    )


@router.get("/monitors")
def list_temporal_monitors(
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    rules = TemporalInvariantRegistry.ensure_default_rules(db, organization_id)
    db.commit()
    return {
        "organization_id": organization_id,
        "total_rules": len(rules),
        "rules": [
            {
                "id": r.id,
                "rule_id": r.rule_id,
                "name": r.name,
                "ltl_formula": r.ltl_formula,
                "description": r.description,
                "severity": r.severity,
                "enforcement_action": r.enforcement_action,
                "is_enabled": r.is_enabled,
                "rule_params": r.rule_params,
            }
            for r in rules
        ],
    }


@router.get("/violations")
def list_compositional_violations(
    organization_id: str = Query(...),
    task_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    query = db.query(TemporalMonitorViolation).filter(TemporalMonitorViolation.organization_id == organization_id)
    if task_id:
        query = query.filter(TemporalMonitorViolation.task_id == task_id)
    if severity:
        query = query.filter(TemporalMonitorViolation.severity == severity.upper())
    rows = query.order_by(TemporalMonitorViolation.created_at.desc()).all()
    return [
        {
            "id": v.id,
            "task_id": v.task_id,
            "rule_id": v.rule_id,
            "violation_class": v.violation_class,
            "trigger_event_id": v.trigger_event_id,
            "agent_id": v.agent_id,
            "severity": v.severity,
            "enforcement_action": v.enforcement_action,
            "causal_chain_ids": v.causal_chain_ids,
            "explanation": v.explanation,
            "evidence_json": v.evidence_json,
            "resolved": v.resolved,
            "created_at": v.created_at.isoformat(),
        }
        for v in rows
    ]


@router.get("/tasks/{task_id}/trace")
def get_compositional_task_trace(
    task_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    return CausalTraceBuilder.build_task_trace(db, organization_id, task_id)


@router.get("/budgets")
def list_workflow_budgets(
    organization_id: str = Query(...),
    task_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    WorkflowBudgetEngine.ensure_default_policy(db, organization_id)
    db.commit()
    policies = (
        db.query(WorkflowBudgetPolicy)
        .filter(WorkflowBudgetPolicy.organization_id == organization_id)
        .order_by(WorkflowBudgetPolicy.created_at.desc())
        .all()
    )
    rec_query = db.query(BudgetConsumptionRecord).filter(BudgetConsumptionRecord.organization_id == organization_id)
    if task_id:
        rec_query = rec_query.filter(BudgetConsumptionRecord.task_id == task_id)
    records = rec_query.order_by(BudgetConsumptionRecord.created_at.desc()).limit(200).all()

    return {
        "organization_id": organization_id,
        "policies": [
            {
                "id": p.id,
                "name": p.name,
                "is_active": p.is_active,
                "max_total_invocations": p.max_total_invocations,
                "max_delegation_depth": p.max_delegation_depth,
                "max_per_agent_operations": p.max_per_agent_operations,
                "max_recursive_calls": p.max_recursive_calls,
                "max_resource_units": p.max_resource_units,
                "max_estimated_tokens": p.max_estimated_tokens,
                "max_wall_seconds": p.max_wall_seconds,
                "max_repeated_action_pattern": p.max_repeated_action_pattern,
            }
            for p in policies
        ],
        "recent_consumption": [
            {
                "id": r.id,
                "task_id": r.task_id,
                "agent_id": r.agent_id,
                "action": r.action,
                "resource": r.resource,
                "invocations_used": r.invocations_used,
                "agent_invocations_used": r.agent_invocations_used,
                "resource_units_used": r.resource_units_used,
                "estimated_tokens_used": r.estimated_tokens_used,
                "delegation_depth_observed": r.delegation_depth_observed,
                "repeated_pattern_count": r.repeated_pattern_count,
                "recursive_loop_count": r.recursive_loop_count,
                "decision": r.decision,
                "reason_code": r.reason_code,
                "created_at": r.created_at.isoformat(),
            }
            for r in records
        ],
    }


@router.post("/budgets")
def create_or_update_workflow_budget(
    payload: BudgetPolicyUpsertRequest,
    db: Session = Depends(get_db),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
) -> dict[str, Any]:
    assert_org_access(actor, payload.organization_id)
    row = WorkflowBudgetEngine.upsert_policy(
        db,
        payload.organization_id,
        payload.name,
        max_total_invocations=payload.max_total_invocations,
        max_delegation_depth=payload.max_delegation_depth,
        max_per_agent_operations=payload.max_per_agent_operations,
        max_recursive_calls=payload.max_recursive_calls,
        max_resource_units=payload.max_resource_units,
        max_estimated_tokens=payload.max_estimated_tokens,
        max_wall_seconds=payload.max_wall_seconds,
        max_repeated_action_pattern=payload.max_repeated_action_pattern,
        activate=payload.activate,
    )
    return {
        "id": row.id,
        "name": row.name,
        "is_active": row.is_active,
        "max_total_invocations": row.max_total_invocations,
        "max_delegation_depth": row.max_delegation_depth,
        "max_per_agent_operations": row.max_per_agent_operations,
        "max_recursive_calls": row.max_recursive_calls,
        "max_resource_units": row.max_resource_units,
        "max_estimated_tokens": row.max_estimated_tokens,
        "max_wall_seconds": row.max_wall_seconds,
        "max_repeated_action_pattern": row.max_repeated_action_pattern,
    }

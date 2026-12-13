"""Causal trace reconstruction across compositional events, budgets, and DEAG delegations."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.database.models import (
    Agent,
    BudgetConsumptionRecord,
    CompositionalEvent,
    TemporalMonitorViolation,
)
from app.tasks.service import TaskService


class CausalTraceBuilder:
    @staticmethod
    def build_task_trace(db: Session, organization_id: str, task_id: str) -> dict[str, Any]:
        task = TaskService.get_task(db, organization_id, task_id)
        agents = {
            a.id: {"name": a.name, "role_type": a.role_type, "status": a.status}
            for a in db.query(Agent).filter(Agent.organization_id == organization_id).all()
        }

        events = (
            db.query(CompositionalEvent)
            .filter(
                CompositionalEvent.organization_id == organization_id,
                CompositionalEvent.task_id == task_id,
            )
            .order_by(CompositionalEvent.seq_index.asc(), CompositionalEvent.created_at.asc())
            .all()
        )
        violations = (
            db.query(TemporalMonitorViolation)
            .filter(
                TemporalMonitorViolation.organization_id == organization_id,
                TemporalMonitorViolation.task_id == task_id,
            )
            .order_by(TemporalMonitorViolation.created_at.asc())
            .all()
        )
        budgets = (
            db.query(BudgetConsumptionRecord)
            .filter(
                BudgetConsumptionRecord.organization_id == organization_id,
                BudgetConsumptionRecord.task_id == task_id,
            )
            .order_by(BudgetConsumptionRecord.created_at.asc())
            .all()
        )

        edges: list[dict[str, Any]] = []
        for idx in range(len(events)):
            cur = events[idx]
            if cur.parent_agent_id:
                edges.append(
                    {
                        "source_agent_id": cur.parent_agent_id,
                        "target_agent_id": cur.agent_id,
                        "event_id": cur.id,
                        "edge_kind": "DELEGATED_STEP",
                        "provenance_label": cur.provenance_label,
                    }
                )
            elif idx > 0 and events[idx - 1].agent_id != cur.agent_id:
                edges.append(
                    {
                        "source_agent_id": events[idx - 1].agent_id,
                        "target_agent_id": cur.agent_id,
                        "event_id": cur.id,
                        "edge_kind": "WORKFLOW_HANDOFF",
                        "provenance_label": cur.provenance_label,
                    }
                )

        latest_budget = budgets[-1] if budgets else None
        return {
            "task": {
                "id": task.id,
                "title": task.title,
                "status": task.status,
            },
            "event_count": len(events),
            "violation_count": len(violations),
            "events": [
                {
                    "id": e.id,
                    "seq_index": e.seq_index,
                    "timestamp": e.event_timestamp.isoformat(),
                    "agent_id": e.agent_id,
                    "agent_name": (agents.get(e.agent_id) or {}).get("name", e.agent_id),
                    "parent_agent_id": e.parent_agent_id,
                    "action": e.action,
                    "resource": e.resource,
                    "provenance_label": e.provenance_label,
                    "capability_id": e.capability_id,
                    "policy_decision": e.policy_decision,
                    "effect_reference": e.effect_reference,
                    "correlation_id": e.correlation_id,
                    "delegation_depth": e.delegation_depth,
                    "estimated_tokens": e.estimated_tokens,
                    "resource_units": e.resource_units,
                    "record_hash": e.record_hash,
                }
                for e in events
            ],
            "causal_edges": edges,
            "violations": [
                {
                    "id": v.id,
                    "rule_id": v.rule_id,
                    "violation_class": v.violation_class,
                    "agent_id": v.agent_id,
                    "severity": v.severity,
                    "enforcement_action": v.enforcement_action,
                    "causal_chain_ids": v.causal_chain_ids,
                    "explanation": v.explanation,
                    "evidence_json": v.evidence_json,
                    "created_at": v.created_at.isoformat(),
                }
                for v in violations
            ],
            "latest_budget_snapshot": (
                {
                    "invocations_used": latest_budget.invocations_used,
                    "agent_invocations_used": latest_budget.agent_invocations_used,
                    "resource_units_used": latest_budget.resource_units_used,
                    "estimated_tokens_used": latest_budget.estimated_tokens_used,
                    "delegation_depth_observed": latest_budget.delegation_depth_observed,
                    "repeated_pattern_count": latest_budget.repeated_pattern_count,
                    "recursive_loop_count": latest_budget.recursive_loop_count,
                    "decision": latest_budget.decision,
                    "reason_code": latest_budget.reason_code,
                }
                if latest_budget
                else None
            ),
        }

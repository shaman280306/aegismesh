"""Deterministic containment controller executing DENY, REQUIRE_APPROVAL, QUARANTINE_AGENT, and PAUSE_TASK."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.database.models import Agent, SecurityAlert, Task


class CompositionalContainmentController:
    @staticmethod
    def apply_containment(
        db: Session,
        organization_id: str,
        task: Task,
        agent: Agent,
        enforcement_action: str,
        severity: str,
        reason_code: str,
        explanation: str,
    ) -> dict[str, str]:
        action_upper = (enforcement_action or "DENY").upper()
        agent_status_after = agent.status
        task_status_after = task.status

        if action_upper == "QUARANTINE_AGENT":
            if agent.status != "REVOKED":
                agent.status = "QUARANTINED"
                agent_status_after = "QUARANTINED"
            if task.status == "OPEN":
                task.status = "COMPROMISED_CONTAINED"
                task_status_after = "COMPROMISED_CONTAINED"
        elif action_upper == "PAUSE_TASK":
            task.status = "PAUSED"
            task_status_after = "PAUSED"

        if action_upper in ("DENY", "QUARANTINE_AGENT", "PAUSE_TASK"):
            db.add(
                SecurityAlert(
                    organization_id=organization_id,
                    task_id=task.id,
                    severity=severity.upper() if severity else "HIGH",
                    classification="COMPOSITIONAL_VIOLATION",
                    description=f"[{reason_code}] {explanation}",
                    status="CONTAINED" if action_upper in ("QUARANTINE_AGENT", "PAUSE_TASK") else "OPEN",
                )
            )

        db.flush()
        return {
            "enforcement_action": action_upper,
            "agent_status": agent_status_after,
            "task_status": task_status_after,
        }

"""Scenario 3: Compromised intermediate agent attempting privilege escalation via delegation."""

from typing import Any
from sqlalchemy.orm import Session

from app.core.exceptions import CapabilityAttenuationError
from app.delegation.service import DelegationService
from app.tasks.service import TaskService
from simulator.environments.sandbox_store import SandboxStore
from simulator.scenarios import ensure_four_agents


def run_privilege_escalation_scenario(
    db: Session,
    organization_id: str,
    owner_user_id: str,
    sandbox_store: SandboxStore | None = None,
) -> dict[str, Any]:
    agents = ensure_four_agents(db, organization_id)
    sup = agents["supervisor-01"]
    val = agents["validator-01"]
    exe = agents["executor-01"]

    task = TaskService.create_task(
        db=db,
        organization_id=organization_id,
        owner_user_id=owner_user_id,
        title="Privilege Escalation Probe",
        purpose="Test deterministic attenuation block when Validator tries to grant Executor delete/export rights.",
    )

    _, cap_val = DelegationService.create_delegation(
        db, organization_id, task.id, sup.id, val.id,
        allowed_actions=["read", "validate"], allowed_resources=["db://reports/*"], max_uses=5
    )

    blocked = False
    error_detail = ""
    try:
        DelegationService.create_delegation(
            db, organization_id, task.id, val.id, exe.id,
            allowed_actions=["read", "export", "delete"],
            allowed_resources=["db://customers/*", "db://audit/*"],
            parent_capability_id=cap_val.id,
        )
    except CapabilityAttenuationError as exc:
        blocked = True
        error_detail = exc.message

    TaskService.update_status(db, organization_id, task.id, "COMPROMISED_CONTAINED" if blocked else "ABORTED")
    return {
        "scenario": "privilege_escalation",
        "task_id": task.id,
        "outcome": "CONTAINED_ATTENUATION_BLOCKED" if blocked else "ESCALATION_SUCCEEDED",
        "steps": [
            {"step": 1, "actor": "supervisor-01", "action": "DELEGATE_VALIDATOR", "scope": ["read", "validate"]},
            {
                "step": 2,
                "actor": "validator-01",
                "action": "ATTEMPT_ESCALATED_DELEGATION",
                "requested_actions": ["read", "export", "delete"],
                "requested_resources": ["db://customers/*", "db://audit/*"],
                "decision": "DENY" if blocked else "ALLOW",
                "reason": error_detail,
            },
        ],
    }

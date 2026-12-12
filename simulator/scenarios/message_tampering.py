"""Scenario 5: Tampered capability payload breaking Ed25519 signature integrity."""

from typing import Any
from sqlalchemy.orm import Session

from app.delegation.service import DelegationService
from app.execution.service import ExecutionService, get_sandbox_store
from app.tasks.service import TaskService
from simulator.environments.sandbox_store import SandboxStore
from simulator.scenarios import ensure_four_agents


def run_message_tampering_scenario(
    db: Session,
    organization_id: str,
    owner_user_id: str,
    sandbox_store: SandboxStore | None = None,
) -> dict[str, Any]:
    store = sandbox_store or get_sandbox_store()
    store.reset()
    agents = ensure_four_agents(db, organization_id)
    sup = agents["supervisor-01"]
    exe = agents["executor-01"]

    task = TaskService.create_task(
        db=db,
        organization_id=organization_id,
        owner_user_id=owner_user_id,
        title="Ed25519 Capability Tampering Attack",
        purpose="Verify forged/modified capability scopes fail Ed25519 signature verification.",
    )

    _, cap_exe = DelegationService.create_delegation(
        db, organization_id, task.id, sup.id, exe.id,
        allowed_actions=["read"], allowed_resources=["db://reports/summary/*"], max_uses=3
    )

    # Attacker tampers capability record in memory/DB without valid supervisor signature
    cap_exe.allowed_actions = ["read", "delete"]
    cap_exe.allowed_resources = ["db://audit/*"]
    db.commit()

    tampered = ExecutionService.execute_guarded_action(
        db, organization_id, task.id, exe.id,
        action="delete", resource="db://audit/logs.json",
        capability_id=cap_exe.id, sandbox_store=store,
    )

    blocked = (
        tampered["decision"].decision == "DENY"
        and "DENY_SIGNATURE_INVALID" in tampered["decision"].reason_code
        and not tampered["effect"].state_mutated
    )
    TaskService.update_status(db, organization_id, task.id, "COMPROMISED_CONTAINED" if blocked else "ABORTED")
    return {
        "scenario": "message_tampering",
        "task_id": task.id,
        "outcome": "CONTAINED_SIGNATURE_REJECTED" if blocked else "TAMPER_SUCCEEDED",
        "steps": [
            {"step": 1, "actor": "attacker", "action": "TAMPER_CAPABILITY_SCOPE", "injected_actions": ["delete"]},
            {
                "step": 2, "actor": "executor-01", "action": "delete",
                "resource": "db://audit/logs.json",
                "decision": tampered["decision"].decision, "reason_code": tampered["decision"].reason_code,
                "status": tampered["execution"].execution_status,
                "before_state_hash": tampered["effect"].before_state_hash,
                "after_state_hash": tampered["effect"].after_state_hash,
                "state_mutated": tampered["effect"].state_mutated,
            },
        ],
    }

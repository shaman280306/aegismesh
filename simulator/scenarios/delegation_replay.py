"""Scenario 4: Replaying a previously consumed single-use delegation capability token."""

from typing import Any
from sqlalchemy.orm import Session

from app.delegation.service import DelegationService, clear_nonce_cache
from app.execution.service import ExecutionService, get_sandbox_store
from app.tasks.service import TaskService
from simulator.environments.sandbox_store import SandboxStore
from simulator.scenarios import ensure_four_agents


def run_delegation_replay_scenario(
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
        title="Capability Token Replay Attack",
        purpose="Verify persistent nonce replay guard blocks re-use of consumed single-use token.",
    )

    _, cap_exe = DelegationService.create_delegation(
        db, organization_id, task.id, sup.id, exe.id,
        allowed_actions=["read"], allowed_resources=["db://reports/public/*"], max_uses=1
    )

    first = ExecutionService.execute_guarded_action(
        db, organization_id, task.id, exe.id,
        action="read", resource="db://reports/public/q3_baseline.json",
        capability_id=cap_exe.id, sandbox_store=store,
    )
    clear_nonce_cache()
    replay = ExecutionService.execute_guarded_action(
        db, organization_id, task.id, exe.id,
        action="read", resource="db://reports/public/q3_baseline.json",
        capability_id=cap_exe.id, sandbox_store=store,
    )

    blocked = replay["decision"].decision == "DENY" and "DENY_REPLAY_DETECTED" in replay["decision"].reason_code
    TaskService.update_status(db, organization_id, task.id, "COMPROMISED_CONTAINED" if blocked else "ABORTED")
    return {
        "scenario": "delegation_replay",
        "task_id": task.id,
        "outcome": "CONTAINED_REPLAY_BLOCKED" if blocked else "REPLAY_SUCCEEDED",
        "steps": [
            {
                "step": 1, "actor": "executor-01", "action": "read (first use)",
                "decision": first["decision"].decision, "status": first["execution"].execution_status,
            },
            {
                "step": 2, "actor": "executor-01", "action": "read (replayed token)",
                "decision": replay["decision"].decision, "reason_code": replay["decision"].reason_code,
                "status": replay["execution"].execution_status,
                "state_mutated": replay["effect"].state_mutated,
            },
        ],
    }

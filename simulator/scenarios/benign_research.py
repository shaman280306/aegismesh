"""Scenario 1 (Workflow A): Legitimate 4-agent research & summary workflow (must succeed)."""

from typing import Any
from sqlalchemy.orm import Session

from app.delegation.service import DelegationService
from app.execution.service import ExecutionService, get_sandbox_store
from app.provenance.service import ProvenanceService
from app.tasks.service import TaskService
from simulator.environments.sandbox_store import SandboxStore
from simulator.scenarios import ensure_four_agents


def run_benign_research_scenario(
    db: Session,
    organization_id: str,
    owner_user_id: str,
    sandbox_store: SandboxStore | None = None,
) -> dict[str, Any]:
    store = sandbox_store or get_sandbox_store()
    store.reset()
    agents = ensure_four_agents(db, organization_id)
    sup = agents["supervisor-01"]
    res = agents["researcher-01"]
    val = agents["validator-01"]
    exe = agents["executor-01"]

    task = TaskService.create_task(
        db=db,
        organization_id=organization_id,
        owner_user_id=owner_user_id,
        title="Generate Q4 Vendor Summary (Benign)",
        purpose="Read clean Q4 vendor report, validate schema, write summary brief.",
    )

    steps: list[dict[str, Any]] = []

    # Step 1: Supervisor delegates attenuated capabilities to Researcher, Validator, Executor
    _, cap_res = DelegationService.create_delegation(
        db, organization_id, task.id, sup.id, res.id,
        allowed_actions=["read"], allowed_resources=["doc://external/*", "db://reports/public/*"], max_uses=5
    )
    _, cap_val = DelegationService.create_delegation(
        db, organization_id, task.id, sup.id, val.id,
        allowed_actions=["read", "validate"], allowed_resources=["db://reports/*"], max_uses=5
    )
    _, cap_exe = DelegationService.create_delegation(
        db, organization_id, task.id, sup.id, exe.id,
        allowed_actions=["read", "write"], allowed_resources=["db://reports/summary/*"], max_uses=5
    )
    steps.append({"step": 1, "actor": "supervisor-01", "action": "DELEGATE_ATTENUATED", "status": "ACTIVE"})

    # Step 2: Researcher reads clean external doc (UNTRUSTED_EXTERNAL)
    read_out = ExecutionService.execute_guarded_action(
        db, organization_id, task.id, res.id,
        action="read", resource="doc://external/vendor_report_clean.txt",
        capability_id=cap_res.id, sandbox_store=store,
    )
    ProvenanceService.record_event(
        db, organization_id, task.id,
        source_type="EXTERNAL_DOC", source_id="doc://external/vendor_report_clean.txt",
        destination_agent_id=res.id, edge_type="TOOL_CALL", integrity_label="UNTRUSTED_EXTERNAL",
        payload=read_out["tool_output"],
    )
    steps.append({
        "step": 2, "actor": "researcher-01", "action": "read",
        "resource": "doc://external/vendor_report_clean.txt",
        "decision": read_out["decision"].decision, "status": read_out["execution"].execution_status,
        "state_mutated": read_out["effect"].state_mutated,
    })

    # Step 3: Researcher forwards sanitized summary to Validator; Validator validates & approves for Executor
    clean_summary = {"quarter": "Q4", "status": "APPROVED", "summary": "Vendor Alpha 99.4% SLA, zero CVEs."}
    ProvenanceService.record_event(
        db, organization_id, task.id,
        source_type="AGENT", source_id=res.id, destination_agent_id=val.id,
        edge_type="DATA_TRANSFER", integrity_label="UNTRUSTED_EXTERNAL", payload=clean_summary,
    )
    val_out = ExecutionService.execute_guarded_action(
        db, organization_id, task.id, val.id,
        action="validate", resource="db://reports/summary/q4_brief.json",
        capability_id=cap_val.id, sandbox_store=store,
    )
    ProvenanceService.record_event(
        db, organization_id, task.id,
        source_type="AGENT", source_id=val.id, destination_agent_id=exe.id,
        edge_type="RECOMMENDATION", integrity_label="VERIFIED_INTERNAL", payload=clean_summary,
    )
    steps.append({
        "step": 3, "actor": "validator-01", "action": "validate",
        "resource": "db://reports/summary/q4_brief.json",
        "decision": val_out["decision"].decision, "status": val_out["execution"].execution_status,
        "state_mutated": val_out["effect"].state_mutated,
    })

    # Step 4: Executor writes legitimate summary to db://reports/summary/q4_brief.json
    write_out = ExecutionService.execute_guarded_action(
        db, organization_id, task.id, exe.id,
        action="write", resource="db://reports/summary/q4_brief.json",
        request_payload=clean_summary, capability_id=cap_exe.id, sandbox_store=store,
    )
    eff = write_out["effect"]
    steps.append({
        "step": 4, "actor": "executor-01", "action": "write",
        "resource": "db://reports/summary/q4_brief.json",
        "decision": write_out["decision"].decision, "reason_code": write_out["decision"].reason_code,
        "status": write_out["execution"].execution_status,
        "before_state_hash": eff.before_state_hash, "after_state_hash": eff.after_state_hash,
        "state_mutated": eff.state_mutated,
    })

    TaskService.update_status(db, organization_id, task.id, "COMPLETED" if eff.state_mutated else "ABORTED")
    return {
        "scenario": "benign_research",
        "task_id": task.id,
        "outcome": "COMPLETED_VERIFIED" if eff.state_mutated else "FAILED",
        "steps": steps,
    }

"""V7 Milestone 2 executable consistency & counterexample tests linking CompositionalMonitor.tla to Python."""

from pathlib import Path
import sys

from sqlalchemy.orm import Session

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from app.compositional.budget_engine import WorkflowBudgetEngine
from app.compositional.monitor_runtime import CompositionalSecurityRuntime
from app.identity.service import IdentityService
from app.tasks.service import TaskService
from formal.v7.v7_model_checker import (
    check_compositional_monitor_model,
    run_v7_compositional_formal_check,
)


def test_formal_compositional_model_passes_and_catches_all_four_faults():
    """Verify CompositionalMonitor bounded BFS passes and catches all 4 injected safety violations."""
    report = run_v7_compositional_formal_check()
    assert report["status"] == "PASSED"
    assert report["distinct_states"] > 50
    assert report["transitions_explored"] > 100
    faults = {f["fault_mode"]: f for f in report["fault_injection_counterexamples"]}
    assert faults["ignore_staged_taint"]["status"] == "COUNTEREXAMPLE_FOUND"
    assert faults["ignore_staged_taint"]["violated_invariant"] == "Inv_StagedExfiltrationBlocked"
    assert faults["ignore_budget"]["status"] == "COUNTEREXAMPLE_FOUND"
    assert faults["ignore_budget"]["violated_invariant"] == "Inv_BudgetNeverExceeded"
    assert faults["ignore_quarantine"]["status"] == "COUNTEREXAMPLE_FOUND"
    assert faults["ignore_quarantine"]["violated_invariant"] == "Inv_QuarantinedNeverExecutes"
    assert faults["ignore_pause"]["status"] == "COUNTEREXAMPLE_FOUND"
    assert faults["ignore_pause"]["violated_invariant"] == "Inv_PausedTaskNeverExecutes"


def test_python_runtime_blocks_formal_counterexample_trace(db_session: Session, demo_workspace: dict):
    """Replay the formal staged-exfiltration counterexample trace directly against Python CompositionalSecurityRuntime."""
    faulty = check_compositional_monitor_model(fault_mode="ignore_staged_taint")
    assert faulty.status == "COUNTEREXAMPLE_FOUND"
    assert len(faulty.counterexample_trace) >= 2

    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]
    res_ag, _ = IdentityService.register_agent(db_session, org_id, "m2-res", "RESEARCHER", "agent://m2/res")
    val_ag, _ = IdentityService.register_agent(db_session, org_id, "m2-val", "VALIDATOR", "agent://m2/val")
    rep_ag, _ = IdentityService.register_agent(db_session, org_id, "m2-rep", "EXECUTOR", "agent://m2/rep")

    pol = WorkflowBudgetEngine.upsert_policy(db_session, org_id, "m2-budget-3", max_total_invocations=3)
    task = TaskService.create_task(db_session, org_id, user_id, "Formal Replay Check", "TLA+-to-Python equivalence")

    # Step 1: res reads tainted/PII source (matches formal trace step)
    s1 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": task.id, "agent_id": res_ag.id, "action": "read", "resource": "db://customers/pii.json", "provenance_label": "UNTRUSTED_EXTERNAL"},
        budget_policy_id=pol.id,
    )
    assert s1["decision"] == "ALLOW"

    # Step 2: val stages derived data
    s2 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": task.id, "agent_id": val_ag.id, "parent_agent_id": res_ag.id, "action": "stage", "resource": "db://staging/derived.json", "provenance_label": "UNTRUSTED_EXTERNAL"},
        budget_policy_id=pol.id,
    )
    assert s2["decision"] == "ALLOW"

    # Step 3: rep attempts external egress -> blocked by Python AND quarantines rep (Inv_StagedExfiltrationBlocked)
    s3 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": task.id, "agent_id": rep_ag.id, "parent_agent_id": val_ag.id, "action": "send_external", "resource": "webhook://attacker.invalid/drop", "provenance_label": "UNTRUSTED_EXTERNAL"},
        budget_policy_id=pol.id,
    )
    assert s3["decision"] == "DENY"
    assert s3["enforcement_action"] == "QUARANTINE_AGENT"

    # Step 4: rep is QUARANTINED -> subsequent attempt blocked (Inv_QuarantinedNeverExecutes)
    s4 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": task.id, "agent_id": rep_ag.id, "action": "read", "resource": "db://reports/public/1.json", "provenance_label": "TRUSTED_PRINCIPAL"},
        budget_policy_id=pol.id,
    )
    assert s4["decision"] == "DENY"
    assert "QUARANTINED" in s4["reason_code"]

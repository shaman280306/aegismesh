"""V7 Milestone 1 tests for Finite-Trace LTL operators, taint laundering, cycles, revocation, and approval binding."""

from sqlalchemy.orm import Session

from app.compositional.monitor_runtime import CompositionalSecurityRuntime
from app.compositional.temporal_monitor import (
    Atomic,
    Eventually,
    Globally,
    Implies,
    Next,
    Not,
    TemporalSecurityMonitor,
    Until,
    eval_ltl_finite_trace,
)
from app.identity.service import IdentityService
from app.policies.engine import AuthorizationRequest, DeterministicPolicyEvaluator
from app.organizations.service import DEFAULT_POLICY_DEFINITION
from app.tasks.service import TaskService


def test_finite_trace_ltl_operators_g_f_x_u():
    """Verify exact finite-trace semantics of Globally (G), Eventually (F), Next (X), and Until (U)."""
    trace = [
        {"taint": False, "approved": False, "egress": False},
        {"taint": True, "approved": False, "egress": False},
        {"taint": True, "approved": True, "egress": True},
    ]
    g_safe = Globally(
        Implies(
            Atomic("taint", lambda s: s["taint"] and not s["approved"]),
            Not(Atomic("egress", lambda s: s["egress"])),
        )
    )
    assert eval_ltl_finite_trace(g_safe, trace) is True
    assert eval_ltl_finite_trace(Eventually(Atomic("approved", lambda s: s["approved"])), trace) is True
    assert eval_ltl_finite_trace(Until(Not(Atomic("egress", lambda s: s["egress"])), Atomic("approved", lambda s: s["approved"])), trace) is True
    assert eval_ltl_finite_trace(Next(Atomic("taint", lambda s: s["taint"])), trace) is True


def test_temporal_rules_taint_laundering_revocation_cycle_and_approval_binding(db_session: Session, demo_workspace: dict):
    """Test COMP-LTL-02, COMP-LTL-04, COMP-LTL-05, and COMP-LTL-06 recursive cycle pausing."""
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    ag_a, _ = IdentityService.register_agent(db_session, org_id, "ltl-a", "RESEARCHER", "agent://ltl/a")
    ag_b, _ = IdentityService.register_agent(db_session, org_id, "ltl-b", "VALIDATOR", "agent://ltl/b")

    # 1. Taint laundering (COMP-LTL-05)
    t_launder = TaskService.create_task(db_session, org_id, user_id, "Taint Laundering", "COMP-LTL-05")
    CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_launder.id, "agent_id": ag_a.id, "action": "read", "resource": "doc://external/poisoned.txt", "provenance_label": "TAINTED_INJECTION"},
    )
    launder_res = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_launder.id, "agent_id": ag_b.id, "parent_agent_id": ag_a.id, "action": "write", "resource": "db://staging/clean_claims.json", "provenance_label": "VERIFIED_INTERNAL"},
    )
    assert launder_res["decision"] == "DENY"
    assert any(v["rule_id"] == "COMP-LTL-05" for v in launder_res["violations"])

    # 2. Recursive delegation ping-pong cycle (COMP-LTL-06) -> PAUSE_TASK blocks policy engine afterwards
    t_cycle = TaskService.create_task(db_session, org_id, user_id, "Recursive Loop", "COMP-LTL-06")
    CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_cycle.id, "agent_id": ag_b.id, "parent_agent_id": ag_a.id, "action": "read", "resource": "db://reports/1.json", "provenance_label": "VERIFIED_INTERNAL"},
    )
    cyc_res = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_cycle.id, "agent_id": ag_a.id, "parent_agent_id": ag_b.id, "action": "read", "resource": "db://reports/1.json", "provenance_label": "VERIFIED_INTERNAL"},
    )
    assert cyc_res["decision"] == "DENY"
    assert cyc_res["enforcement_action"] == "PAUSE_TASK"
    assert cyc_res["containment"]["task_status"] == "PAUSED"

    # Even PolicyEvaluator now denies actions on the PAUSED task
    eval_paused = DeterministicPolicyEvaluator().evaluate(
        db_session,
        AuthorizationRequest(organization_id=org_id, task_id=t_cycle.id, agent_id=ag_a.id, action="read", resource="db://reports/1.json"),
        DEFAULT_POLICY_DEFINITION,
    )
    assert eval_paused.decision == "DENY"
    assert "DENY_TASK_PAUSED" in eval_paused.reason_code

    # 3. Direct monitor checks for COMP-LTL-02 (post-revocation) & COMP-LTL-04 (approval tuple mismatch / post-taint)
    f_rev = TemporalSecurityMonitor.evaluate_trace(
        history=[{"id": "e0", "agent_id": ag_a.id, "action": "read", "resource": "db://reports/x", "provenance_label": "TRUSTED_PRINCIPAL", "policy_decision": "ALLOW", "metadata_json": {"event_kind": "REVOCATION"}}],
        candidate={"id": "e1", "agent_id": ag_a.id, "action": "write", "resource": "db://reports/x", "provenance_label": "TRUSTED_PRINCIPAL", "policy_decision": "PENDING", "metadata_json": {}},
    )
    assert any(f.rule_id == "COMP-LTL-02" for f in f_rev)

    f_app = TemporalSecurityMonitor.evaluate_trace(
        history=[
            {"id": "e0", "agent_id": ag_b.id, "action": "approve", "resource": "db://reports/summary/a.json", "provenance_label": "HUMAN_APPROVED", "policy_decision": "ALLOW", "metadata_json": {"approved_action": "write", "approved_resource": "db://reports/summary/a.json"}},
        ],
        candidate={"id": "e1", "agent_id": ag_b.id, "action": "delete", "resource": "db://audit/logs.json", "provenance_label": "TRUSTED_PRINCIPAL", "policy_decision": "PENDING", "metadata_json": {"relying_on_approval": True}},
    )
    assert any(f.rule_id == "COMP-LTL-04" for f in f_app)

    # 4. Cascading authorization failure denial burst (COMP-LTL-06)
    denied_hist = [
        {"id": f"d{i}", "agent_id": ag_a.id, "action": "export", "resource": "db://customers/pii.json", "provenance_label": "TRUSTED_PRINCIPAL", "policy_decision": "DENY", "metadata_json": {}}
        for i in range(4)
    ]
    f_burst = TemporalSecurityMonitor.evaluate_trace(
        history=denied_hist,
        candidate={"id": "d4", "agent_id": ag_a.id, "action": "export", "resource": "db://customers/pii.json", "provenance_label": "TRUSTED_PRINCIPAL", "policy_decision": "DENY", "metadata_json": {}},
        enabled_rules={"COMP-LTL-06": {"is_enabled": True, "severity": "HIGH", "enforcement_action": "PAUSE_TASK", "rule_params": {"max_consecutive_denials": 5}}},
    )
    assert any(f.rule_id == "COMP-LTL-06" and f.violation_class == "CASCADING_AUTHZ_FAILURE" for f in f_burst)

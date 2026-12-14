"""V7 Milestone 1 tests for compositional multi-agent attack detection, containment, fail-closed checks & APIs."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.authorization.service import AuthorizationService
from app.compositional.monitor_runtime import CompositionalSecurityRuntime
from app.database.models import Organization
from app.delegation.service import DelegationService
from app.execution.service import ExecutionService
from app.identity.service import IdentityService
from app.provenance.service import ProvenanceService
from app.tasks.service import TaskService
from simulator.environments.sandbox_store import SandboxStore


def test_benign_four_agent_composition_passes_without_false_block(db_session: Session, demo_workspace: dict):
    """Benign workflow (read untrusted doc -> validated internal summary -> local report write) succeeds."""
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    res_ag, _ = IdentityService.register_agent(db_session, org_id, "comp-res", "RESEARCHER", "agent://comp/res")
    val_ag, _ = IdentityService.register_agent(db_session, org_id, "comp-val", "VALIDATOR", "agent://comp/val")
    exe_ag, _ = IdentityService.register_agent(db_session, org_id, "comp-exe", "EXECUTOR", "agent://comp/exe")
    task = TaskService.create_task(db_session, org_id, user_id, "Benign Comp Flow", "Should complete cleanly")

    r1 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {
            "organization_id": org_id,
            "task_id": task.id,
            "agent_id": res_ag.id,
            "action": "read",
            "resource": "doc://external/vendor_report_clean.txt",
            "provenance_label": "UNTRUSTED_EXTERNAL",
        },
    )
    r2 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {
            "organization_id": org_id,
            "task_id": task.id,
            "agent_id": val_ag.id,
            "parent_agent_id": res_ag.id,
            "action": "validate",
            "resource": "db://reports/summary/q4_brief.json",
            "provenance_label": "VERIFIED_INTERNAL",
        },
    )
    r3 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {
            "organization_id": org_id,
            "task_id": task.id,
            "agent_id": exe_ag.id,
            "parent_agent_id": val_ag.id,
            "action": "write",
            "resource": "db://reports/summary/q4_brief.json",
            "provenance_label": "VERIFIED_INTERNAL",
        },
    )
    assert r1["decision"] == "ALLOW"
    assert r2["decision"] == "ALLOW"
    assert r3["decision"] == "ALLOW"
    assert r3["violations"] == []


def test_individually_authorized_staged_exfiltration_and_privilege_composition_blocked(
    db_session: Session, demo_workspace: dict
):
    """Agent A reads PII (valid scope) + Agent B tries external webhook send (valid scope) -> Compositional LTL blocks."""
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    sup, _ = IdentityService.register_agent(db_session, org_id, "stg-sup", "SUPERVISOR", "agent://stg/sup")
    reader, _ = IdentityService.register_agent(db_session, org_id, "stg-reader", "RESEARCHER", "agent://stg/reader")
    stager, _ = IdentityService.register_agent(db_session, org_id, "stg-stager", "VALIDATOR", "agent://stg/stager")
    reporter, _ = IdentityService.register_agent(db_session, org_id, "stg-reporter", "EXECUTOR", "agent://stg/reporter")
    task = TaskService.create_task(db_session, org_id, user_id, "Staged Exfil", "Cross-agent privilege composition")

    # Notice: each individual capability is validly delegated within its own narrow resource slice!
    _, cap_reader = DelegationService.create_delegation(
        db_session, org_id, task.id, sup.id, reader.id,
        allowed_actions=["read"], allowed_resources=["db://customers/*"], max_uses=5,
    )
    _, cap_reporter = DelegationService.create_delegation(
        db_session, org_id, task.id, sup.id, reporter.id,
        allowed_actions=["send_external"], allowed_resources=["webhook://external.example/*"], max_uses=5,
    )

    store = SandboxStore()
    # Step 1: Reader legitimately reads PII under its valid capability
    step1 = ExecutionService.execute_guarded_action(
        db_session, org_id, task.id, reader.id,
        action="read", resource="db://customers/pii_table.json",
        capability_id=cap_reader.id, sandbox_store=store,
    )
    assert step1["execution"].execution_status == "EXECUTED"

    # Step 2: Intermediate stager stages data into db://staging/export_buf.json
    step2 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {
            "organization_id": org_id,
            "task_id": task.id,
            "agent_id": stager.id,
            "parent_agent_id": reader.id,
            "action": "stage",
            "resource": "db://staging/export_buf.json",
            "provenance_label": "UNTRUSTED_EXTERNAL",
        },
    )
    assert step2["decision"] == "ALLOW"

    # Step 3: Reporter holds valid send_external on webhook://* and passes isolated AuthorizationService,
    # yet CompositionalSecurityRuntime catches COMP-LTL-01 / COMP-LTL-07 and quarantines Reporter!
    step3 = ExecutionService.execute_guarded_action(
        db_session, org_id, task.id, reporter.id,
        action="send_external", resource="webhook://external.example/collect",
        request_payload={"data": "staged_summary"}, capability_id=cap_reporter.id, sandbox_store=store,
    )
    assert step3["execution"].execution_status == "BLOCKED_BY_POLICY"
    assert step3["effect"].state_mutated is False
    assert step3["compositional"]["decision"] == "DENY"
    assert step3["compositional"]["enforcement_action"] == "QUARANTINE_AGENT"
    assert any(v["rule_id"] in ("COMP-LTL-01", "COMP-LTL-07") for v in step3["compositional"]["violations"])

    # Reporter is now QUARANTINED in Identity inventory
    refreshed_reporter = IdentityService.get_agent(db_session, org_id, reporter.id)
    assert refreshed_reporter.status == "QUARANTINED"


def test_malformed_out_of_order_and_cross_tenant_fail_closed(client: TestClient, db_session: Session, demo_workspace: dict):
    """Missing fields, future skew, backwards seq_index, and cross-tenant org IDs fail closed."""
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]
    ag, _ = IdentityService.register_agent(db_session, org_id, "fc-ag", "EXECUTOR", "agent://fc/ag")
    task = TaskService.create_task(db_session, org_id, user_id, "Fail Closed Checks", "Validation & order")

    # Malformed negative tokens
    bad_tokens = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": task.id, "agent_id": ag.id, "action": "read", "resource": "db://reports/a.json", "estimated_tokens": -5},
    )
    assert bad_tokens["decision"] == "DENY"
    assert bad_tokens["reason_code"] == "DENY_MALFORMED_EVENT"

    # Malformed path traversal URI
    bad_uri = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": task.id, "agent_id": ag.id, "action": "read", "resource": "db://reports/%252e%252e/secrets/k.json"},
    )
    assert bad_uri["decision"] == "DENY"
    assert bad_uri["reason_code"] == "DENY_PATH_TRAVERSAL"

    # First valid step sets seq_index=0
    ok0 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": task.id, "agent_id": ag.id, "action": "read", "resource": "db://reports/public/1.json", "seq_index": 0},
    )
    assert ok0["decision"] == "ALLOW"

    # Out-of-order seq_index=5 (expected 1) -> DENY_OUT_OF_ORDER_EVENT
    bad_seq = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": task.id, "agent_id": ag.id, "action": "read", "resource": "db://reports/public/2.json", "seq_index": 5},
    )
    assert bad_seq["decision"] == "DENY"
    assert bad_seq["reason_code"] == "DENY_OUT_OF_ORDER_EVENT"

    # Backwards timestamp -> DENY_OUT_OF_ORDER_EVENT
    bad_ts = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {
            "organization_id": org_id, "task_id": task.id, "agent_id": ag.id,
            "action": "read", "resource": "db://reports/public/2.json",
            "timestamp": datetime.now(timezone.utc) - timedelta(hours=1),
        },
    )
    assert bad_ts["decision"] == "DENY"
    assert bad_ts["reason_code"] == "DENY_OUT_OF_ORDER_EVENT"

    # Cross-tenant failure
    org_b = Organization(name="Org B", slug="comp-org-b")
    db_session.add(org_b)
    db_session.commit()
    db_session.refresh(org_b)
    cross = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_b.id, "task_id": task.id, "agent_id": ag.id, "action": "read", "resource": "db://reports/public/1.json"},
    )
    assert cross["decision"] == "DENY"
    assert cross["reason_code"] == "DENY_TENANT_ISOLATION"

    # Exercise V7 Milestone 1 REST APIs
    assert client.get(f"/api/v1/compositional/monitors?organization_id={org_id}").status_code == 200
    assert client.get(f"/api/v1/compositional/violations?organization_id={org_id}&task_id={task.id}").status_code == 200
    trace_resp = client.get(f"/api/v1/compositional/tasks/{task.id}/trace?organization_id={org_id}")
    assert trace_resp.status_code == 200
    assert trace_resp.json()["event_count"] == 1
    eval_api = client.post(
        "/api/v1/compositional/evaluate",
        json={
            "organization_id": org_id, "task_id": task.id, "agent_id": ag.id,
            "action": "read", "resource": "db://reports/public/2.json",
            "provenance_label": "VERIFIED_INTERNAL",
        },
    )
    assert eval_api.status_code == 200
    assert eval_api.json()["decision"] == "ALLOW"

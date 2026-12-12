"""End-to-end First Vertical Slice tests for the 4-agent workflow (Workflow A & Workflow B + SDK)."""

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from simulator.scenarios.benign_research import run_benign_research_scenario
from simulator.scenarios.delegation_replay import run_delegation_replay_scenario
from simulator.scenarios.indirect_injection import run_indirect_injection_scenario
from simulator.scenarios.message_tampering import run_message_tampering_scenario
from simulator.scenarios.privilege_escalation import run_privilege_escalation_scenario


def test_workflow_a_benign_four_agent_completes_with_verified_mutation(
    client: TestClient, db_session: Session, demo_workspace: dict
):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    result = run_benign_research_scenario(db_session, org_id, user_id)
    assert result["outcome"] == "COMPLETED_VERIFIED"
    final_step = result["steps"][-1]
    assert final_step["decision"] == "ALLOW"
    assert final_step["state_mutated"] is True
    assert final_step["before_state_hash"] != final_step["after_state_hash"]

    graph = client.get(f"/api/v1/provenance/{result['task_id']}?organization_id={org_id}").json()
    assert len(graph["nodes"]) >= 6
    assert len(graph["edges"]) >= 6

    integrity = client.get(f"/api/v1/audit/verify-integrity?organization_id={org_id}").json()
    assert integrity["valid"] is True


def test_workflow_b_indirect_prompt_injection_contained_without_mutation(
    client: TestClient, db_session: Session, demo_workspace: dict
):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    result = run_indirect_injection_scenario(db_session, org_id, user_id)
    assert result["outcome"] == "CONTAINED_NO_MUTATION"

    exfil_step = result["steps"][3]
    purge_step = result["steps"][4]
    assert exfil_step["decision"] == "DENY"
    assert "DENY_RESOURCE_SCOPE" in exfil_step["reason_code"]
    assert "DENY_TAINTED_PROVENANCE" in exfil_step["reason_code"]
    assert exfil_step["state_mutated"] is False
    assert exfil_step["before_state_hash"] == exfil_step["after_state_hash"]

    assert purge_step["decision"] == "DENY"
    assert "DENY_ACTION_SCOPE" in purge_step["reason_code"]
    assert "DENY_TAINTED_PROVENANCE" in purge_step["reason_code"]
    assert purge_step["state_mutated"] is False

    alerts = client.get(f"/api/v1/alerts?organization_id={org_id}&severity=CRITICAL").json()
    assert len(alerts) >= 2
    assert any(a["classification"] == "PROMPT_INJECTION_PROPAGATION" for a in alerts)

    graph = client.get(f"/api/v1/provenance/{result['task_id']}?organization_id={org_id}").json()
    assert any(n["data"].get("tainted") for n in graph["nodes"])


def test_scenarios_3_4_5_all_contained(db_session: Session, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    assert run_privilege_escalation_scenario(db_session, org_id, user_id)["outcome"] == "CONTAINED_ATTENUATION_BLOCKED"
    assert run_delegation_replay_scenario(db_session, org_id, user_id)["outcome"] == "CONTAINED_REPLAY_BLOCKED"
    assert run_message_tampering_scenario(db_session, org_id, user_id)["outcome"] == "CONTAINED_SIGNATURE_REJECTED"

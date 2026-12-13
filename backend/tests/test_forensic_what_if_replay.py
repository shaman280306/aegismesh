"""Tests for Time-Travel Forensic Timeline reconstruction and Counterfactual What-If Replay."""

from fastapi.testclient import TestClient


def test_forensic_timeline_and_counterfactual_what_if_replay(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]
    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}

    # Activate permissive policy first (taint check disabled) to simulate historical misconfiguration
    client.post(
        "/api/v1/policies",
        headers=headers,
        json={
            "organization_id": org_id,
            "name": "permissive-legacy",
            "policy_definition": {
                "block_tainted_provenance": False,
                "require_verified_internal_for_mutation": False,
            },
            "activate": True,
        },
    )

    sup = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "for-sup",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/for-sup",
        },
    ).json()
    exe = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "for-exe",
            "role_type": "EXECUTOR",
            "identity_uri": "agent://aegismesh/for-exe",
        },
    ).json()
    task = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "title": "Historical Permissive Breach",
            "purpose": "Record tainted mutation under legacy policy then replay under strict policy",
        },
    ).json()
    cap = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read", "write"],
            "allowed_resources": ["db://reports/summary/*"],
            "max_uses": 5,
        },
    ).json()["capability"]

    client.post(
        "/api/v1/provenance",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "source_type": "EXTERNAL_DOC",
            "source_id": "doc://external/poisoned.txt",
            "destination_agent_id": exe["id"],
            "edge_type": "TOOL_CALL",
            "integrity_label": "TAINTED_INJECTION",
        },
    )
    orig = client.post(
        "/api/v1/executions",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "write",
            "resource": "db://reports/summary/q4_brief.json",
            "request_payload": {"status": "HISTORICAL_TAINTED_WRITE"},
            "capability_id": cap["id"],
        },
    ).json()
    assert orig["decision"]["decision"] == "ALLOW"
    assert orig["effect"]["state_mutated"] is True

    # 1. Inspect chronological forensic timeline
    tl = client.get(f"/api/v1/forensics/tasks/{task['id']}/timeline?organization_id={org_id}")
    assert tl.status_code == 200
    assert tl.json()["total_frames"] >= 3

    # 2. Counterfactual What-If replay against strict taint policy
    what_if = client.post(
        f"/api/v1/forensics/tasks/{task['id']}/replay-what-if",
        json={
            "organization_id": org_id,
            "candidate_policy_definition": {
                "block_tainted_provenance": True,
                "require_verified_internal_for_mutation": True,
            },
        },
    )
    assert what_if.status_code == 200
    w_data = what_if.json()
    assert w_data["dry_run_isolated"] is True
    assert w_data["prevented_by_what_if_count"] == 1
    assert w_data["steps"][0]["original_decision"] == "ALLOW"
    assert w_data["steps"][0]["what_if_decision"] == "DENY"
    assert w_data["steps"][0]["counterfactual_status"] == "PREVENTED_BY_WHAT_IF"

    # Audit chain remains intact and unaltered
    integrity = client.get(f"/api/v1/audit/verify-integrity?organization_id={org_id}").json()
    assert integrity["valid"] is True

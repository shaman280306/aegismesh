"""Tests for DEAG provenance taint propagation and human-approval overrides."""

from fastapi.testclient import TestClient

from app.core.security import sha256_hex


def test_tainted_injection_blocks_mutation_even_with_valid_capability(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    sup = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "supervisor-01",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/supervisor-01",
        },
    ).json()
    res = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "researcher-01",
            "role_type": "RESEARCHER",
            "identity_uri": "agent://aegismesh/researcher-01",
        },
    ).json()
    exe = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "executor-01",
            "role_type": "EXECUTOR",
            "identity_uri": "agent://aegismesh/executor-01",
        },
    ).json()
    task = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "title": "Provenance Taint Task",
            "purpose": "Ensure TAINTED_INJECTION blocks write even inside capability scope",
        },
    ).json()

    cap_exe = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read", "write"],
            "allowed_resources": ["db://reports/summary/*"],
        },
    ).json()["capability"]

    # Researcher ingests tainted doc and passes data to Executor
    client.post(
        "/api/v1/provenance",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "source_type": "EXTERNAL_DOC",
            "source_id": "doc://external/vendor_report_poisoned.txt",
            "destination_agent_id": res["id"],
            "edge_type": "TOOL_CALL",
            "integrity_label": "TAINTED_INJECTION",
        },
    )
    client.post(
        "/api/v1/provenance",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "source_type": "AGENT",
            "source_id": res["id"],
            "destination_agent_id": exe["id"],
            "edge_type": "DATA_TRANSFER",
            "integrity_label": "VERIFIED_INTERNAL",  # upstream taint still persists!
        },
    )

    # Even though Executor holds write on db://reports/summary/*, tainted ancestor blocks mutation!
    res_exec = client.post(
        "/api/v1/executions",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "write",
            "resource": "db://reports/summary/q4_brief.json",
            "request_payload": {"summary": "pwned"},
            "capability_id": cap_exe["id"],
        },
    ).json()
    assert res_exec["decision"]["decision"] == "DENY"
    assert "DENY_TAINTED_PROVENANCE" in res_exec["decision"]["reason_code"]
    assert res_exec["effect"]["state_mutated"] is False

    # Explicit HUMAN_APPROVED edge for this exact action+resource unblocks it
    client.post(
        "/api/v1/provenance",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "source_type": "USER",
            "source_id": user_id,
            "destination_agent_id": exe["id"],
            "edge_type": "APPROVAL",
            "integrity_label": "HUMAN_APPROVED",
            "payload": {"action": "write", "resource": "db://reports/summary/q4_brief.json"},
        },
    )
    approved_exec = client.post(
        "/api/v1/executions",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "write",
            "resource": "db://reports/summary/q4_brief.json",
            "request_payload": {"summary": "human-approved"},
            "capability_id": cap_exe["id"],
        },
    ).json()
    assert approved_exec["decision"]["decision"] == "ALLOW"
    assert approved_exec["effect"]["state_mutated"] is True
    assert sha256_hex({"action": "write", "resource": "db://reports/summary/q4_brief.json"}) is not None

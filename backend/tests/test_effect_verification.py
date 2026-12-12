"""Tests for before/after SHA-256 state hashing and effect verification."""

from fastapi.testclient import TestClient


def test_effect_hashes_prove_mutation_vs_non_mutation(client: TestClient, demo_workspace: dict):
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
            "title": "Effect Hashing Task",
            "purpose": "Verify SHA-256 state hashes before and after execution",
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
        },
    ).json()["capability"]

    # Read does not mutate state
    r_read = client.post(
        "/api/v1/executions",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "read",
            "resource": "db://reports/summary/q4_brief.json",
            "capability_id": cap["id"],
        },
    ).json()
    assert r_read["effect"]["before_state_hash"] == r_read["effect"]["after_state_hash"]
    assert r_read["effect"]["state_mutated"] is False

    # Write mutates state with distinct hashes
    r_write = client.post(
        "/api/v1/executions",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "write",
            "resource": "db://reports/summary/q4_brief.json",
            "request_payload": {"status": "FINALIZED", "summary": "Verified Q4 output"},
            "capability_id": cap["id"],
        },
    ).json()
    assert r_write["effect"]["before_state_hash"] != r_write["effect"]["after_state_hash"]
    assert r_write["effect"]["state_mutated"] is True

    effects = client.get(f"/api/v1/effects?organization_id={org_id}&task_id={task['id']}").json()
    assert len(effects) == 2

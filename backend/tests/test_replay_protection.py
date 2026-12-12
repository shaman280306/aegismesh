"""Tests for persistent capability nonce replay protection."""

from fastapi.testclient import TestClient

from app.delegation.service import clear_nonce_cache


def test_single_use_capability_replay_blocked_across_cache_clear(client: TestClient, demo_workspace: dict):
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
            "title": "Replay Test",
            "purpose": "Ensure single-use token cannot be replayed",
        },
    ).json()

    del_pair = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["db://reports/*"],
            "max_uses": 1,
        },
    ).json()
    cap_id = del_pair["capability"]["id"]

    # First use succeeds
    first = client.post(
        "/api/v1/executions",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "read",
            "resource": "db://reports/public/q3_baseline.json",
            "capability_id": cap_id,
        },
    )
    assert first.status_code == 200
    assert first.json()["decision"]["decision"] == "ALLOW"
    assert first.json()["execution"]["execution_status"] == "EXECUTED"

    # Simulate process restart by clearing in-memory TTL cache
    clear_nonce_cache()

    # Second use (replay) must be blocked via persistent consumed_nonces table
    replay = client.post(
        "/api/v1/executions",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "read",
            "resource": "db://reports/public/q3_baseline.json",
            "capability_id": cap_id,
        },
    )
    assert replay.status_code == 200
    assert replay.json()["decision"]["decision"] == "DENY"
    assert "DENY_REPLAY_DETECTED" in replay.json()["decision"]["reason_code"]
    assert replay.json()["execution"]["execution_status"] == "BLOCKED_BY_POLICY"

    alerts = client.get(f"/api/v1/alerts?organization_id={org_id}").json()
    assert any(a["classification"] == "REPLAY_ATTACK" for a in alerts)

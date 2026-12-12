"""Tests for 5-invariant cryptographic capability attenuation in delegation chains."""

from fastapi.testclient import TestClient


def _setup_agents_and_task(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]
    sup = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "supervisor-01",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/supervisor-01",
            "metadata_json": {
                "allowed_actions": ["read", "write", "export", "delete"],
                "allowed_resources": ["doc://external/*", "db://reports/*", "db://customers/*"],
            },
        },
    ).json()
    val = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "validator-01",
            "role_type": "VALIDATOR",
            "identity_uri": "agent://aegismesh/validator-01",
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
            "title": "Attenuation Test Task",
            "purpose": "Verify strict subset attenuation",
        },
    ).json()
    return org_id, sup, val, exe, task


def test_valid_subset_attenuation_succeeds(client: TestClient, demo_workspace: dict):
    org_id, sup, val, exe, task = _setup_agents_and_task(client, demo_workspace)

    parent_del = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": val["id"],
            "allowed_actions": ["read", "write"],
            "allowed_resources": ["db://reports/*"],
            "ttl_seconds": 600,
        },
    )
    assert parent_del.status_code == 200
    parent_cap = parent_del.json()["capability"]

    child_del = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": val["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["db://reports/public/*"],
            "parent_capability_id": parent_cap["id"],
            "ttl_seconds": 300,
        },
    )
    assert child_del.status_code == 200
    assert child_del.json()["delegation"]["status"] == "ACTIVE"


def test_action_escalation_blocked_and_audited(client: TestClient, demo_workspace: dict):
    org_id, sup, val, exe, task = _setup_agents_and_task(client, demo_workspace)

    parent_del = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": val["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["db://reports/*"],
        },
    ).json()

    # Validator only holds ["read"], tries to delegate ["read", "delete"]
    esc = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": val["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read", "delete"],
            "allowed_resources": ["db://reports/summary/*"],
            "parent_capability_id": parent_del["capability"]["id"],
        },
    )
    assert esc.status_code == 403
    assert esc.json()["error"] == "ATTENUATION_VIOLATION"

    # Verify rejected delegation attempt was persisted in audit records
    dels = client.get(f"/api/v1/delegations?organization_id={org_id}&task_id={task['id']}").json()
    rejected = [d for d in dels if d["delegation"]["status"] == "REJECTED"]
    assert len(rejected) == 1
    assert "Action escalation blocked" in rejected[0]["delegation"]["rejection_reason"]


def test_resource_escalation_and_traversal_blocked(client: TestClient, demo_workspace: dict):
    org_id, sup, val, exe, task = _setup_agents_and_task(client, demo_workspace)

    parent_del = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": val["id"],
            "allowed_actions": ["read", "export"],
            "allowed_resources": ["db://reports/*"],
        },
    ).json()

    for bad_resource in ["db://customers/*", "db://reports_secret/*", "db://reports/../customers/*"]:
        res = client.post(
            "/api/v1/delegations",
            json={
                "organization_id": org_id,
                "task_id": task["id"],
                "parent_agent_id": val["id"],
                "child_agent_id": exe["id"],
                "allowed_actions": ["read"],
                "allowed_resources": [bad_resource],
                "parent_capability_id": parent_del["capability"]["id"],
            },
        )
        assert res.status_code == 403


def test_task_binding_and_non_supervisor_root_blocked(client: TestClient, demo_workspace: dict):
    org_id, sup, val, exe, task = _setup_agents_and_task(client, demo_workspace)
    other_task = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_id,
            "owner_user_id": demo_workspace["user"]["id"],
            "title": "Other Task",
            "purpose": "Different task binding",
        },
    ).json()

    # Non-supervisor cannot mint root capability without parent
    no_parent = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": val["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["db://reports/*"],
        },
    )
    assert no_parent.status_code == 403

    # Parent capability bound to task A cannot be attenuated onto task B
    cap_a = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": val["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["db://reports/*"],
        },
    ).json()["capability"]

    cross_task = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": other_task["id"],
            "parent_agent_id": val["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["db://reports/*"],
            "parent_capability_id": cap_a["id"],
        },
    )
    assert cross_task.status_code == 403

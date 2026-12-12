"""Tests for strict multi-tenant organization_id isolation."""

from fastapi.testclient import TestClient


def test_cross_tenant_access_denied(client: TestClient):
    org_a = client.post(
        "/api/v1/auth/bootstrap",
        json={"org_name": "Org Alpha", "org_slug": "org-alpha", "user_email": "alpha@aegismesh.local"},
    ).json()
    org_b = client.post(
        "/api/v1/auth/bootstrap",
        json={"org_name": "Org Beta", "org_slug": "org-beta", "user_email": "beta@aegismesh.local"},
    ).json()

    org_a_id = org_a["organization"]["id"]
    org_b_id = org_b["organization"]["id"]

    agent_a = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_a_id,
            "name": "alpha-sup",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://alpha/sup",
        },
    ).json()
    task_a = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_a_id,
            "owner_user_id": org_a["user"]["id"],
            "title": "Alpha Secret Task",
            "purpose": "Tenant A isolated task",
        },
    ).json()

    # Org B cannot fetch Org A agent or task
    assert client.get(f"/api/v1/agents/{agent_a['id']}?organization_id={org_b_id}").status_code == 403
    assert client.get(f"/api/v1/tasks/{task_a['id']}?organization_id={org_b_id}").status_code == 403
    assert client.get(f"/api/v1/provenance/{task_a['id']}?organization_id={org_b_id}").status_code == 403

    # Org B agent cannot authorize against Org A task
    agent_b = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_b_id,
            "name": "beta-exe",
            "role_type": "EXECUTOR",
            "identity_uri": "agent://beta/exe",
        },
    ).json()
    auth = client.post(
        "/api/v1/authorize",
        json={
            "organization_id": org_b_id,
            "task_id": task_a["id"],
            "agent_id": agent_b["id"],
            "action": "read",
            "resource": "db://reports/public/q3_baseline.json",
        },
    ).json()
    assert auth["decision"] == "DENY"
    assert auth["reason_code"] == "DENY_TENANT_ISOLATION"

"""Tests for agent identity registration, Ed25519 key validation, and revocation containment."""

from fastapi.testclient import TestClient

from app.core.security import generate_ed25519_keypair


def test_register_agent_auto_ed25519_and_list(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    resp = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "supervisor-01",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/supervisor-01",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["key_algorithm"] == "Ed25519"
    assert data["status"] == "ACTIVE"
    assert "BEGIN PUBLIC KEY" in data["public_key_pem"]
    assert data["private_key_generated"] is True

    # Duplicate identity_uri rejected
    dup = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "supervisor-dup",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/supervisor-01",
        },
    )
    assert dup.status_code == 409

    listed = client.get(f"/api/v1/agents?organization_id={org_id}")
    assert listed.status_code == 200
    assert len(listed.json()) == 1


def test_register_with_custom_key_and_invalid_key(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    _, pub_pem = generate_ed25519_keypair()

    ok = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "custom-agent",
            "role_type": "RESEARCHER",
            "identity_uri": "agent://aegismesh/custom-01",
            "public_key_pem": pub_pem,
        },
    )
    assert ok.status_code == 200
    assert ok.json()["private_key_generated"] is False

    bad = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "bad-agent",
            "role_type": "RESEARCHER",
            "identity_uri": "agent://aegismesh/bad-01",
            "public_key_pem": "not-a-valid-pem-key",
        },
    )
    assert bad.status_code == 400


def test_revoke_agent_cascades_capabilities_and_emits_alert(client: TestClient, demo_workspace: dict):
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
    task = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "title": "Test Task",
            "purpose": "Verify revocation containment",
        },
    ).json()

    del_resp = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": res["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["doc://external/*"],
        },
    )
    assert del_resp.status_code == 200

    rev = client.post(
        f"/api/v1/agents/{res['id']}/revoke",
        json={"organization_id": org_id, "reason": "Compromise detected"},
    )
    assert rev.status_code == 200
    assert rev.json()["status"] == "REVOKED"

    detail = client.get(f"/api/v1/agents/{res['id']}?organization_id={org_id}").json()
    assert detail["capabilities"][0]["is_revoked"] is True

    alerts = client.get(f"/api/v1/alerts?organization_id={org_id}").json()
    assert any("researcher-01" in a["description"] for a in alerts)

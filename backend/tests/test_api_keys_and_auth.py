"""Tests for enterprise auth portal endpoints, scoped am_live_ API keys, and SDK X-Aegis-API-Key auth."""

from fastapi.testclient import TestClient

from sdk.aegismesh import AegisMeshClient


def test_api_key_creation_scoped_enforcement_and_revocation(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    admin_token = demo_workspace["access_token"]

    # Mint scoped API key allowing authorize:eval and rag:query, but NOT agents:write
    mint = client.post(
        "/api/v1/auth/api-keys",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "organization_id": org_id,
            "name": "rag-eval-worker",
            "scopes": ["authorize:eval", "rag:query"],
            "ttl_days": 30,
        },
    )
    assert mint.status_code == 200
    data = mint.json()
    raw_key = data["raw_key"]
    assert raw_key.startswith("am_live_")
    assert data["key_prefix"] == raw_key[:16]

    # /auth/me identifies api_key actor
    me = client.get("/api/v1/auth/me", headers={"X-Aegis-API-Key": raw_key})
    assert me.status_code == 200
    assert me.json()["auth_type"] == "api_key"
    assert sorted(me.json()["scopes"]) == ["authorize:eval", "rag:query"]

    # Allowed scope succeeds (rag:query)
    rag_q = client.post(
        "/api/v1/rag/query",
        headers={"X-Aegis-API-Key": raw_key},
        json={"organization_id": org_id, "query": "vendor policy"},
    )
    assert rag_q.status_code == 200

    # Disallowed scope denied (agents:write)
    agent_reg = client.post(
        "/api/v1/agents",
        headers={"X-Aegis-API-Key": raw_key},
        json={
            "organization_id": org_id,
            "name": "blocked-by-scope",
            "role_type": "RESEARCHER",
            "identity_uri": "agent://sdk/blocked",
        },
    )
    assert agent_reg.status_code == 403
    assert agent_reg.json()["error"] == "API_KEY_SCOPE_DENIED"

    # SDK client using api_key sends X-Aegis-API-Key
    sdk = AegisMeshClient(organization_id=org_id, api_key=raw_key)
    assert sdk._client.headers["X-Aegis-API-Key"] == raw_key

    # Revoke key -> subsequent calls fail with 401 API_KEY_REVOKED
    rev = client.post(
        f"/api/v1/auth/api-keys/{data['id']}/revoke?organization_id={org_id}",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert rev.status_code == 200
    assert rev.json()["is_active"] is False

    after_rev = client.get("/api/v1/auth/me", headers={"X-Aegis-API-Key": raw_key})
    assert after_rev.status_code == 401
    assert after_rev.json()["error"] == "API_KEY_REVOKED"

"""Tests for AES-256-GCM Envelope KMS, zero-downtime key rotation grace period, and version revocation."""

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
import pytest

from app.core.kms import EnvelopeKmsService


def test_envelope_kms_aes_gcm_roundtrip_and_aad_integrity():
    pem = "-----BEGIN PRIVATE KEY-----\nTESTKEYMATERIAL\n-----END PRIVATE KEY-----"
    aad = "org1:agent1:v1"
    wrapped = EnvelopeKmsService.encrypt_private_key(pem, aad=aad)
    assert EnvelopeKmsService.decrypt_private_key(wrapped, aad=aad) == pem

    with pytest.raises(InvalidTag):
        EnvelopeKmsService.decrypt_private_key(wrapped, aad="org1:agent2:v1")


def test_agent_key_rotation_grace_period_and_version_revocation(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]
    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}

    sup = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "kms-sup",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/kms-sup",
        },
    ).json()
    exe = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "kms-exe",
            "role_type": "EXECUTOR",
            "identity_uri": "agent://aegismesh/kms-exe",
        },
    ).json()
    task = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "title": "KMS Rotation Task",
            "purpose": "Verify rotating grace period vs revoked key version",
        },
    ).json()

    # Issue capability signed by sup v1
    cap_v1 = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["db://reports/summary/*"],
            "max_uses": 10,
        },
    ).json()["capability"]

    # Rotate sup key to v2 (v1 enters ROTATING_GRACE for 24h)
    rot = client.post(
        f"/api/v1/agents/{sup['id']}/rotate-key",
        headers=headers,
        json={"organization_id": org_id, "grace_hours": 24, "revoke_previous": False},
    )
    assert rot.status_code == 200
    assert rot.json()["new_version"] == 2

    # In-flight cap_v1 still verifies during ROTATING_GRACE
    auth_grace = client.post(
        "/api/v1/authorize",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "read",
            "resource": "db://reports/summary/q4_brief.json",
            "capability_id": cap_v1["id"],
        },
    ).json()
    assert auth_grace["decision"] == "ALLOW"

    # Issue new capability signed by sup v2
    cap_v2 = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["read"],
            "allowed_resources": ["db://reports/summary/*"],
            "max_uses": 10,
        },
    ).json()["capability"]

    # Revoke v1 explicitly -> cap_v1 fails while cap_v2 continues working
    rev_v1 = client.post(
        f"/api/v1/agents/{sup['id']}/keys/1/revoke?organization_id={org_id}",
        headers=headers,
    )
    assert rev_v1.status_code == 200
    assert rev_v1.json()["status"] == "REVOKED"

    auth_v1_revoked = client.post(
        "/api/v1/authorize",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "read",
            "resource": "db://reports/summary/q4_brief.json",
            "capability_id": cap_v1["id"],
        },
    ).json()
    assert auth_v1_revoked["decision"] == "DENY"
    assert "DENY_SIGNATURE_INVALID" in auth_v1_revoked["reason_code"]

    auth_v2_ok = client.post(
        "/api/v1/authorize",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "read",
            "resource": "db://reports/summary/q4_brief.json",
            "capability_id": cap_v2["id"],
        },
    ).json()
    assert auth_v2_ok["decision"] == "ALLOW"

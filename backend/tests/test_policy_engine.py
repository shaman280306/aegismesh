"""Tests for deterministic PolicyEngine: signature tampering, expiry, dry-run simulation, approval."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.database.models import Capability


def test_tampered_signature_and_expired_token_denied(client: TestClient, db_session: Session, demo_workspace: dict):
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
            "title": "Tamper Test",
            "purpose": "Verify Ed25519 signature & expiry checks",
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
        },
    ).json()
    cap_id = del_pair["capability"]["id"]

    # Tamper capability allowed_actions directly in DB without re-signing
    cap = db_session.query(Capability).filter(Capability.id == cap_id).first()
    cap.allowed_actions = ["read", "delete"]
    db_session.commit()

    resp = client.post(
        "/api/v1/authorize",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "delete",
            "resource": "db://reports/summary/q4_brief.json",
            "capability_id": cap_id,
        },
    ).json()
    assert resp["decision"] == "DENY"
    assert "DENY_SIGNATURE_INVALID" in resp["reason_code"]

    # Also verify expired token check
    cap.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    db_session.commit()
    resp_exp = client.post(
        "/api/v1/authorize",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "read",
            "resource": "db://reports/public/q3_baseline.json",
            "capability_id": cap_id,
        },
    ).json()
    assert resp_exp["decision"] == "DENY"
    assert "DENY_CAPABILITY_EXPIRED" in resp_exp["reason_code"]


def test_policy_simulation_and_require_approval(client: TestClient, demo_workspace: dict):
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
            "title": "Policy Sim Task",
            "purpose": "Test dry-run & approval policy",
        },
    ).json()

    del_pair = client.post(
        "/api/v1/delegations",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "parent_agent_id": sup["id"],
            "child_agent_id": exe["id"],
            "allowed_actions": ["write", "delete"],
            "allowed_resources": ["db://reports/summary/*"],
        },
    ).json()

    sim = client.post(
        "/api/v1/policies/simulate",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "delete",
            "resource": "db://reports/summary/q4_brief.json",
            "capability_id": del_pair["capability"]["id"],
            "policy_definition": {"require_approval_actions": ["delete"]},
        },
    ).json()
    assert sim["dry_run"] is True
    assert sim["decision"] == "REQUIRE_APPROVAL"
    assert sim["reason_code"] == "REQUIRE_HUMAN_APPROVAL"

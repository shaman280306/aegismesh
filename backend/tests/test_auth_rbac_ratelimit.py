"""Tests for JWT authentication, RBAC role enforcement, cross-tenant JWT checks, and rate limiting."""

from fastapi.testclient import TestClient

from app.core.rate_limit import get_rate_limiter


def test_jwt_register_login_and_rbac_enforcement(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    owner_headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}

    # Unauthenticated self-registration into an existing organization is rejected (P0-1)
    unauth_owner_attempt = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker-owner@aegismesh.local",
            "full_name": "Unauthorized Escalator",
            "password": "attacker-pass-123",
            "organization_id": org_id,
            "role": "OWNER",
        },
    )
    assert unauth_owner_attempt.status_code == 403
    assert unauth_owner_attempt.json()["error"] == "ORG_JOIN_REQUIRES_ADMIN"

    # Authenticated OWNER registers VIEWER and ADMIN users in the same org
    viewer_reg = client.post(
        "/api/v1/auth/register",
        headers=owner_headers,
        json={
            "email": "viewer@aegismesh.local",
            "full_name": "Audit Viewer",
            "password": "viewer-pass-123",
            "organization_id": org_id,
            "role": "VIEWER",
        },
    )
    assert viewer_reg.status_code == 200
    viewer_token = viewer_reg.json()["access_token"]

    admin_reg = client.post(
        "/api/v1/auth/register",
        headers=owner_headers,
        json={
            "email": "admin@aegismesh.local",
            "full_name": "SecOps Admin",
            "password": "admin-pass-123",
            "organization_id": org_id,
            "role": "ADMIN",
        },
    )
    assert admin_reg.status_code == 200

    # Login endpoint verifies password and returns JWT
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegismesh.local", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    good_login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@aegismesh.local", "password": "admin-pass-123"},
    )
    assert good_login.status_code == 200
    admin_token = good_login.json()["access_token"]

    # VIEWER is denied policy creation (403 RBAC_INSUFFICIENT_ROLE)
    viewer_policy = client.post(
        "/api/v1/policies",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={
            "organization_id": org_id,
            "name": "viewer-attempt",
            "policy_definition": {"fail_closed": True},
        },
    )
    assert viewer_policy.status_code == 403
    assert viewer_policy.json()["error"] == "RBAC_INSUFFICIENT_ROLE"

    # ADMIN is allowed policy creation (200)
    admin_policy = client.post(
        "/api/v1/policies",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "organization_id": org_id,
            "name": "admin-policy",
            "policy_definition": {"fail_closed": True},
            "activate": True,
        },
    )
    assert admin_policy.status_code == 200

    # Register user in Org B and verify cross-tenant policy write denied
    org_b = client.post(
        "/api/v1/auth/register",
        json={
            "email": "orgb@aegismesh.local",
            "full_name": "Org B Admin",
            "password": "orgb-pass-123",
            "org_name": "Org B",
            "org_slug": "org-b-rbac",
            "role": "ADMIN",
        },
    ).json()
    cross = client.post(
        "/api/v1/policies",
        headers={"Authorization": f"Bearer {org_b['access_token']}"},
        json={
            "organization_id": org_id,
            "name": "cross-tenant-hack",
            "policy_definition": {},
        },
    )
    assert cross.status_code == 403


def test_token_bucket_rate_limiter_enforces_429(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    get_rate_limiter().reset(capacity=2, refill_per_sec=0.0)

    payload = {
        "organization_id": org_id,
        "task_id": "nonexistent",
        "agent_id": "nonexistent",
        "action": "read",
        "resource": "db://reports/public/q3_baseline.json",
    }
    r1 = client.post("/api/v1/authorize", json=payload)
    r2 = client.post("/api/v1/authorize", json=payload)
    r3 = client.post("/api/v1/authorize", json=payload)
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert r3.json()["error"] == "RATE_LIMIT_EXCEEDED"

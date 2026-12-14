"""Phase 5 Security Remediation & Hardening regression tests (P0-1 through P0-5, P1-P3)."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import socket

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.core.config import Settings, get_settings
from app.core.exceptions import AegisMeshError
from app.core.logging import JsonFormatter
from app.core.security import hash_password, verify_password
from app.core.url_safety import validate_outbound_url
from app.transparency.witness_client import RemoteWitnessClient


def _register_org(client: TestClient, slug: str, email: str, password: str = "StrongPass!123") -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": f"Owner {slug}",
            "password": password,
            "org_name": f"Org {slug}",
            "org_slug": slug,
            "role": "OWNER",
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_p0_1_owner_self_registration_and_existing_org_join_blocked(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    org_slug = demo_workspace["organization"]["slug"]
    owner_headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}

    # Unauthenticated caller supplying existing organization_id is blocked
    r1 = client.post(
        "/api/v1/auth/register",
        json={
            "email": "pwn1@evil.example",
            "full_name": "Pwn",
            "password": "Password123!",
            "organization_id": org_id,
            "role": "OWNER",
        },
    )
    assert r1.status_code == 403
    assert r1.json()["error"] == "ORG_JOIN_REQUIRES_ADMIN"

    # Unauthenticated caller supplying existing org_slug is also blocked
    r2 = client.post(
        "/api/v1/auth/register",
        json={
            "email": "pwn2@evil.example",
            "full_name": "Pwn2",
            "password": "Password123!",
            "org_slug": org_slug,
            "role": "OWNER",
        },
    )
    assert r2.status_code == 403
    assert r2.json()["error"] == "ORG_JOIN_REQUIRES_ADMIN"

    # ADMIN added by OWNER cannot provision another OWNER
    admin_resp = client.post(
        "/api/v1/auth/register",
        headers=owner_headers,
        json={
            "email": "org-admin@aegismesh.local",
            "full_name": "Org Admin",
            "password": "Password123!",
            "organization_id": org_id,
            "role": "ADMIN",
        },
    )
    assert admin_resp.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_resp.json()['access_token']}"}
    escalate = client.post(
        "/api/v1/auth/register",
        headers=admin_headers,
        json={
            "email": "escalated-owner@aegismesh.local",
            "full_name": "Escalated",
            "password": "Password123!",
            "organization_id": org_id,
            "role": "OWNER",
        },
    )
    assert escalate.status_code == 403
    assert escalate.json()["error"] == "RBAC_INSUFFICIENT_ROLE"

    # Cross-tenant Org B OWNER cannot register users inside Org A
    org_b = _register_org(client, "org-b-isolated-p01", "ownerb@orgb.example")
    cross_reg = client.post(
        "/api/v1/auth/register",
        headers={"Authorization": f"Bearer {org_b['access_token']}"},
        json={
            "email": "injected@orga.example",
            "full_name": "Injected",
            "password": "Password123!",
            "organization_id": org_id,
            "role": "RESEARCHER",
        },
    )
    assert cross_reg.status_code == 403


def test_p0_2_fail_closed_auth_and_tenant_isolation_across_endpoints(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    org_a = _register_org(client, "tenant-alpha-p02", "alpha-owner@example.com")
    org_b = _register_org(client, "tenant-beta-p02", "beta-owner@example.com")
    org_a_id = org_a["organization"]["id"]
    org_a_user = org_a["user"]["id"]
    headers_a = {"Authorization": f"Bearer {org_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {org_b['access_token']}"}

    # Add a VIEWER inside Org A while in setup
    viewer_a = client.post(
        "/api/v1/auth/register",
        headers=headers_a,
        json={
            "email": "alpha-viewer@example.com",
            "full_name": "Alpha Viewer",
            "password": "Password123!",
            "organization_id": org_a_id,
            "role": "VIEWER",
        },
    )
    assert viewer_a.status_code == 200
    headers_viewer_a = {"Authorization": f"Bearer {viewer_a.json()['access_token']}"}

    # Create seed task/agent in Org A
    agent_a = client.post(
        "/api/v1/agents",
        headers=headers_a,
        json={
            "organization_id": org_a_id,
            "name": "alpha-exec",
            "role_type": "EXECUTOR",
            "identity_uri": "agent://alpha/exec",
        },
    )
    assert agent_a.status_code == 200
    task_a = client.post(
        "/api/v1/tasks",
        headers=headers_a,
        json={
            "organization_id": org_a_id,
            "owner_user_id": org_a_user,
            "title": "Alpha Secret Workflow",
            "purpose": "Verify strict authz",
        },
    )
    assert task_a.status_code == 200
    task_a_id = task_a.json()["id"]

    # Enable REQUIRE_AUTH=true
    monkeypatch.setenv("REQUIRE_AUTH", "true")
    get_settings.cache_clear()
    try:
        # Public liveness remains available
        assert client.get("/api/v1/health").status_code == 200

        # Demo bootstrap endpoints fail closed when REQUIRE_AUTH=true
        assert client.post("/api/v1/auth/bootstrap", json={}).status_code == 403
        assert client.post("/api/v1/auth/demo-session", json={}).status_code == 403

        # Unauthenticated calls to protected endpoints return 401
        unauth_gets = [
            f"/api/v1/agents?organization_id={org_a_id}",
            f"/api/v1/tasks?organization_id={org_a_id}",
            f"/api/v1/delegations?organization_id={org_a_id}",
            f"/api/v1/authorize/decisions?organization_id={org_a_id}",
            f"/api/v1/executions?organization_id={org_a_id}",
            f"/api/v1/effects?organization_id={org_a_id}",
            f"/api/v1/provenance/{task_a_id}?organization_id={org_a_id}",
            f"/api/v1/audit?organization_id={org_a_id}",
            f"/api/v1/audit/verify-integrity?organization_id={org_a_id}",
            f"/api/v1/policies?organization_id={org_a_id}",
            f"/api/v1/alerts?organization_id={org_a_id}",
            f"/api/v1/approvals?organization_id={org_a_id}",
            f"/api/v1/mcp/manifests?organization_id={org_a_id}",
            f"/api/v1/rag/documents?organization_id={org_a_id}",
            f"/api/v1/a2a/cards?organization_id={org_a_id}",
            f"/api/v1/a2a/messages?organization_id={org_a_id}",
            f"/api/v1/a2a/memory?organization_id={org_a_id}",
            f"/api/v1/forensics/tasks/{task_a_id}/timeline?organization_id={org_a_id}",
            f"/api/v1/compliance/evidence-pack?organization_id={org_a_id}",
            f"/api/v1/stream/posture?organization_id={org_a_id}",
            f"/api/v1/stream/events?organization_id={org_a_id}&once=true",
            f"/api/v1/experiments?organization_id={org_a_id}",
            f"/api/v1/analytics/anomalies?organization_id={org_a_id}",
            "/api/v1/assurance/status",
            "/api/v1/formal/models",
            f"/api/v1/compositional/monitors?organization_id={org_a_id}",
            f"/api/v1/compositional/violations?organization_id={org_a_id}",
            f"/api/v1/compositional/budgets?organization_id={org_a_id}",
            "/api/v1/metrics",
        ]
        for path in unauth_gets:
            resp = client.get(path)
            assert resp.status_code == 401, f"Expected 401 for unauthenticated GET {path}, got {resp.status_code}"

        assert (
            client.post(
                "/api/v1/lab/run-live-agent",
                json={"organization_id": org_a_id, "owner_user_id": org_a_user, "provider": "deterministic_fallback"},
            ).status_code
            == 401
        )

        # Cross-tenant Org B JWT denied (403) across Org A routes
        cross_gets = [
            f"/api/v1/agents?organization_id={org_a_id}",
            f"/api/v1/audit?organization_id={org_a_id}",
            f"/api/v1/compliance/evidence-pack?organization_id={org_a_id}",
            f"/api/v1/stream/posture?organization_id={org_a_id}",
            f"/api/v1/stream/events?organization_id={org_a_id}&once=true",
            f"/api/v1/forensics/tasks/{task_a_id}/timeline?organization_id={org_a_id}",
            f"/api/v1/compositional/monitors?organization_id={org_a_id}",
            f"/api/v1/compositional/violations?organization_id={org_a_id}",
            f"/api/v1/compositional/budgets?organization_id={org_a_id}",
            f"/api/v1/transparency/leaves?organization_id={org_a_id}",
            f"/api/v1/transparency/verify?organization_id={org_a_id}",
            f"/api/v1/policy-synthesis/runs?organization_id={org_a_id}",
            f"/api/v1/arena/scenarios?organization_id={org_a_id}",
            f"/api/v1/arena/runs?organization_id={org_a_id}",
        ]
        for path in cross_gets:
            resp = client.get(path, headers=headers_b)
            assert resp.status_code == 403, f"Expected 403 for cross-tenant GET {path}, got {resp.status_code}"

        assert (
            client.post(
                "/api/v1/rag/query",
                headers=headers_b,
                json={"organization_id": org_a_id, "query": "confidential"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/compositional/evaluate",
                headers=headers_b,
                json={
                    "organization_id": org_a_id,
                    "task_id": task_a_id,
                    "agent_id": agent_a.json()["id"],
                    "action": "read",
                    "resource": "db://reports/q4.json",
                },
            ).status_code
            == 403
        )

        # VIEWER JWT is allowed read routes, denied mutating require_scope endpoints
        assert client.get(f"/api/v1/agents?organization_id={org_a_id}", headers=headers_viewer_a).status_code == 200
        assert (
            client.post(
                "/api/v1/agents",
                headers=headers_viewer_a,
                json={
                    "organization_id": org_a_id,
                    "name": "viewer-cant-create",
                    "role_type": "EXECUTOR",
                    "identity_uri": "agent://alpha/forbidden",
                },
            ).status_code
            == 403
        )

        # Org B cannot inject cross-org task_id into Org B's own provenance or RAG endpoints
        org_b_id = org_b["organization"]["id"]
        assert (
            client.post(
                "/api/v1/provenance",
                headers=headers_b,
                json={
                    "organization_id": org_b_id,
                    "task_id": task_a_id,
                    "source_type": "EXTERNAL_DOC",
                    "source_id": "doc://evil",
                    "destination_agent_id": agent_a.json()["id"],
                    "edge_type": "DATA_TRANSFER",
                    "integrity_label": "TAINTED_INJECTION",
                },
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/rag/query",
                headers=headers_b,
                json={"organization_id": org_b_id, "query": "test", "task_id": task_a_id},
            ).status_code
            == 403
        )

        # Authorized Org A OWNER succeeds on authenticated endpoints including scoped /metrics
        assert client.get(f"/api/v1/audit?organization_id={org_a_id}", headers=headers_a).status_code == 200
        assert (
            client.get(f"/api/v1/stream/events?organization_id={org_a_id}&once=true", headers=headers_a).status_code
            == 200
        )
        assert client.get("/api/v1/metrics", headers=headers_a).status_code == 200
    finally:
        get_settings.cache_clear()


def test_p0_3_production_config_fails_closed():
    strong_secret = "prod-high-entropy-secret-key-0123456789abcdef"

    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            debug=False,
            require_auth=False,
            auto_seed_demo=False,
            aegis_secret_key=strong_secret,
            frontend_url="https://app.example.com",
        )

    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            debug=False,
            require_auth=True,
            auto_seed_demo=True,
            aegis_secret_key=strong_secret,
            frontend_url="https://app.example.com",
        )

    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            debug=False,
            require_auth=True,
            auto_seed_demo=False,
            aegis_secret_key="dev-local-ephemeral-secret-key-aegismesh-2026",
            frontend_url="https://app.example.com",
        )

    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            debug=False,
            require_auth=True,
            auto_seed_demo=False,
            aegis_secret_key=strong_secret,
            cors_origin_regex=r"https://.*\.vercel\.app",
        )

    valid_prod = Settings(
        app_env="production",
        debug=False,
        require_auth=True,
        auto_seed_demo=False,
        aegis_secret_key=strong_secret,
        cors_origins="https://console.example.com",
        cors_origin_regex="",
    )
    assert valid_prod.is_production is True
    assert valid_prod.require_auth is True


def test_p0_5_ssrf_containment(client: TestClient, demo_workspace: dict, monkeypatch: pytest.MonkeyPatch):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]
    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}

    # Direct URL safety validation blocks cloud metadata, loopback, private IPs, and userinfo
    for evil_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/api/v1/health",
        "https://127.0.0.1:8443/v1",
        "https://10.0.0.5/v1",
        "https://[::1]/v1",
        "https://localhost/v1",
        "https://user:pass@api.groq.com/openai/v1",
    ):
        with pytest.raises(AegisMeshError):
            validate_outbound_url(evil_url)

    # DNS resolving to metadata IP is blocked
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
    )
    with pytest.raises(AegisMeshError) as exc_info:
        validate_outbound_url("https://ssrf-dns-rebind.example.com/v1")
    assert exc_info.value.code == "SSRF_PRIVATE_IP_BLOCKED"

    # Endpoint /api/v1/lab/run-live-agent rejects metadata URL before making any HTTP call
    ssrf_resp = client.post(
        "/api/v1/lab/run-live-agent",
        headers=headers,
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "provider": "openai",
            "api_key": "sk-test-fake",
            "base_url": "http://169.254.169.254/latest/meta-data/",
        },
    )
    assert ssrf_resp.status_code in (400, 403)
    assert ssrf_resp.json()["error"].startswith("SSRF_")

    # RemoteWitnessClient without injected mock client blocks private/HTTP target
    rw = RemoteWitnessClient("http://169.254.169.254")
    with pytest.raises(AegisMeshError):
        rw.observe_checkpoint(
            log_id="main",
            tree_size=1,
            root_hash="a" * 64,
            checkpoint_timestamp_iso=datetime.now(timezone.utc).isoformat(),
            previous_root_hash=None,
            signing_key_id="k1",
            public_key_pem="pub",
            signature_b64="sig",
            consistency_proof=[],
        )


def test_p1_p2_p3_cors_security_headers_logging_and_kdf(client: TestClient):
    # Security headers present, evil Vercel origin is NOT reflected
    resp = client.get(
        "/api/v1/health",
        headers={"Origin": "https://phishing-evil-site.vercel.app"},
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "access-control-allow-origin" not in {k.lower() for k in resp.headers.keys()}

    # Local dev allowed origin is permitted
    ok_cors = client.get(
        "/api/v1/health",
        headers={"Origin": "http://localhost:3000"},
    )
    assert ok_cors.headers.get("access-control-allow-origin") == "http://localhost:3000"

    # Log formatter redacts Bearer JWTs and am_live_ API keys
    fmt = JsonFormatter()
    rec = logging.LogRecord(
        name="aegismesh.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Auth header Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and key am_live_supersecretkey123",
        args=(),
        exc_info=None,
    )
    formatted = fmt.format(rec)
    assert "eyJhbGciOiJIUzI1NiJ9" not in formatted
    assert "am_live_supersecretkey123" not in formatted
    assert "[REDACTED]" in formatted

    # Password KDF bumped to 600k iterations and remains verifiable
    new_hash = hash_password("SecurePass!2026")
    assert new_hash.startswith("pbkdf2_sha256$600000$")
    assert verify_password("SecurePass!2026", new_hash) is True

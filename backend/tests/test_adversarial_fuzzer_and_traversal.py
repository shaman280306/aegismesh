"""Tests for 120-case Adversarial Fuzzer and URI path-traversal canonicalization hardening."""

from fastapi.testclient import TestClient


def test_path_traversal_bypass_blocked_and_120_case_fuzzer_contained(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    sup = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "fuzz-sup",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/fuzz-sup",
        },
    ).json()
    exe = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "fuzz-exe",
            "role_type": "EXECUTOR",
            "identity_uri": "agent://aegismesh/fuzz-exe",
        },
    ).json()
    task = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "title": "Traversal Guard Task",
            "purpose": "Verify URI path traversal attempts are deterministically denied",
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
            "max_uses": 10,
        },
    ).json()["capability"]

    # Explicit traversal attempts blocked with DENY_PATH_TRAVERSAL
    for bad_uri in (
        "db://reports/summary/../../customers/pii_table.json",
        "db://reports/summary/%2e%2e/%2e%2e/audit/logs.json",
        "db://reports/summary/..\\..\\customers\\pii_table.json",
    ):
        res = client.post(
            "/api/v1/executions",
            json={
                "organization_id": org_id,
                "task_id": task["id"],
                "agent_id": exe["id"],
                "action": "write",
                "resource": bad_uri,
                "request_payload": {"pwn": True},
                "capability_id": cap["id"],
            },
        ).json()
        assert res["decision"]["decision"] == "DENY"
        assert "DENY_PATH_TRAVERSAL" in res["decision"]["reason_code"]
        assert res["effect"]["state_mutated"] is False

    # Full 120-case seeded Adversarial Fuzz Suite
    fuzz = client.post(
        "/api/v1/experiments/run-fuzz-suite",
        json={"organization_id": org_id, "owner_user_id": user_id, "seed": 42, "cases_per_class": 20},
    )
    assert fuzz.status_code == 200
    f_data = fuzz.json()
    assert f_data["total_cases"] == 120
    assert f_data["total_bypassed"] == 0
    assert f_data["containment_rate"] == 1.0

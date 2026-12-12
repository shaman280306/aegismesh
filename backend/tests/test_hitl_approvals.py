"""Tests for Human-in-the-Loop (HITL) approval queue and cryptographic override execution."""

from fastapi.testclient import TestClient


def test_hitl_require_approval_hold_then_signed_override_executes(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    # Activate policy requiring human approval for 'write'
    pol = client.post(
        "/api/v1/policies",
        json={
            "organization_id": org_id,
            "name": "hitl-strict-policy",
            "policy_definition": {"require_approval_actions": ["write"]},
            "activate": True,
        },
    )
    assert pol.status_code == 200

    sup = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "hitl-sup",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/hitl-sup",
        },
    ).json()
    exe = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "hitl-exe",
            "role_type": "EXECUTOR",
            "identity_uri": "agent://aegismesh/hitl-exe",
        },
    ).json()
    task = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "title": "HITL Sensitive Write",
            "purpose": "Hold risky write until operator signs approval override",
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
            "max_uses": 5,
        },
    ).json()["capability"]

    # Initial attempt must hold with PENDING_APPROVAL and zero resource mutation
    held = client.post(
        "/api/v1/executions",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "agent_id": exe["id"],
            "action": "write",
            "resource": "db://reports/summary/q4_brief.json",
            "request_payload": {"status": "HITL_APPROVED_WRITE"},
            "capability_id": cap["id"],
        },
    ).json()
    assert held["decision"]["decision"] == "REQUIRE_APPROVAL"
    assert held["execution"]["execution_status"] == "PENDING_APPROVAL"
    assert held["effect"]["state_mutated"] is False
    assert held["effect"]["before_state_hash"] == held["effect"]["after_state_hash"]
    assert held["approval_request"]["status"] == "PENDING"
    approval_id = held["approval_request"]["id"]

    # Verify approval appears in queue
    queue = client.get(f"/api/v1/approvals?organization_id={org_id}&status=PENDING").json()
    assert len(queue) == 1
    assert queue[0]["id"] == approval_id

    # Operator resolves approval with APPROVE -> records HUMAN_APPROVED provenance + executes with mutation
    resolved = client.post(
        f"/api/v1/approvals/{approval_id}/resolve",
        json={
            "organization_id": org_id,
            "reviewer_user_id": user_id,
            "decision": "APPROVE",
            "reviewer_note": "Verified Q4 payload manually",
        },
    )
    assert resolved.status_code == 200
    body = resolved.json()
    assert body["approval"]["status"] == "APPROVED"
    assert body["approval"]["override_signature"]
    assert body["execution_result"]["decision"] == "ALLOW"
    assert body["execution_result"]["execution_status"] == "EXECUTED"
    assert body["execution_result"]["state_mutated"] is True
    assert body["execution_result"]["before_state_hash"] != body["execution_result"]["after_state_hash"]

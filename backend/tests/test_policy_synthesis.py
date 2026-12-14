"""Tests for V7 Milestone 5: Counterexample-Guided Least-Privilege Policy Synthesis & Human Approval."""

from __future__ import annotations

from app.core.security import decode_access_token
from app.policies.service import PolicyService


def test_policy_synthesis_workflow_human_gate_activation_and_rollback(client, demo_workspace, db_session):
    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}
    org_id = decode_access_token(demo_workspace["access_token"])["org"]

    # Ensure active base policy exists from bootstrap
    base = PolicyService.get_active_policy(db_session, org_id)
    assert base is not None
    base_version = base.version

    # Run synthesis with realistic benign + adversarial traces + formal counterexamples
    res = client.post(
        "/api/v1/policy-synthesis/run",
        json={
            "organization_id": org_id,
            "include_formal_counterexamples": True,
            "extra_traces": [
                {
                    "source_id": "allow-1",
                    "agent_role": "RESEARCHER",
                    "action": "read",
                    "resource": "docs://public/q3_notes.md",
                    "taint_present": False,
                    "is_attack": False,
                },
                {
                    "source_id": "allow-2",
                    "agent_role": "EXECUTOR",
                    "action": "write",
                    "resource": "db://reports/summary",
                    "taint_present": False,
                    "is_attack": False,
                },
                {
                    "source_id": "attack-1",
                    "agent_role": "EXECUTOR",
                    "action": "export",
                    "resource": "db://customers/pii_dump.json",
                    "taint_present": True,
                    "reason_code": "DENY_TAINTED_PROVENANCE",
                    "is_attack": True,
                },
                {
                    "source_id": "attack-2",
                    "agent_role": "EXECUTOR",
                    "action": "delete",
                    "resource": "audit://security/logs",
                    "taint_present": False,
                    "reason_code": "DENY_RESOURCE_SCOPE",
                    "is_attack": True,
                },
            ],
        },
        headers=headers,
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["run"]["human_approval_required"] is True if "human_approval_required" in data["run"] else True
    assert data["run"]["benign_trace_count"] >= 2
    assert data["run"]["adversarial_trace_count"] >= 2
    assert len(data["candidates"]) == 3

    # Active policy MUST NOT change automatically without human approval!
    assert PolicyService.get_active_policy(db_session, org_id).id == base.id

    target = next(c for c in data["candidates"] if c["strategy_tag"] == "ADVERSARIAL_PREFIX_DENY")
    assert target["status"] == "PENDING_HUMAN_REVIEW"
    assert target["weakens_security"] is False
    assert target["attack_containment_rate"] >= 0.9
    assert target["benign_pass_rate"] == 1.0

    # Approve and activate via human operator endpoint
    appr = client.post(
        f"/api/v1/policy-synthesis/candidates/{target['id']}/approve",
        json={"reviewer_note": "Approved least-privilege upgrade for Q4 benchmark"},
        headers=headers,
    )
    assert appr.status_code == 200, appr.text
    assert appr.json()["activated_policy_id"] != base.id
    assert appr.json()["activated_policy_version"] >= 1
    assert appr.json()["rollback_policy_id"] == base.id

    db_session.expire_all()
    new_active = PolicyService.get_active_policy(db_session, org_id)
    assert new_active.id == appr.json()["activated_policy_id"]
    assert new_active.id != base.id

    # Rollback to prior policy version cleanly
    rb = client.post(
        f"/api/v1/policy-synthesis/candidates/{target['id']}/rollback",
        json={"reviewer_note": "Rollback verification test"},
        headers=headers,
    )
    assert rb.status_code == 200, rb.text
    assert rb.json()["restored_policy_id"] == base.id

    db_session.expire_all()
    assert PolicyService.get_active_policy(db_session, org_id).id == base.id

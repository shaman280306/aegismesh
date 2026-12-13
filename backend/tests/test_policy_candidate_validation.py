"""Tests for V7 Milestone 5: Non-weakening invariant enforcement, evidence provenance & runtime enforcement."""

from __future__ import annotations

from app.core.security import decode_access_token
from app.database.models import PolicyCandidate
from app.policies.engine import AuthorizationRequest, DeterministicPolicyEvaluator
from app.policies.service import PolicyService
from app.policy_synthesis.scope_optimizer import is_strictly_non_weakening
from app.policy_synthesis.trace_analyzer import collect_trace_corpus
from app.policy_synthesis.counterexample_validator import evaluate_candidate_policy
from app.policy_synthesis.policy_candidate import PolicySynthesisService


def test_synthesis_never_weakens_security_and_blocks_weakening_activation(client, demo_workspace, db_session):
    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}
    org_id = decode_access_token(demo_workspace["access_token"])["org"]
    base = PolicyService.get_active_policy(db_session, org_id)
    assert base is not None

    weak_def = {
        **base.policy_definition,
        "block_tainted_provenance": False,
    }
    ok, reasons = is_strictly_non_weakening(base.policy_definition, weak_def)
    assert ok is False
    assert any("block_tainted_provenance" in r for r in reasons)

    # Also disabling require_verified_internal_for_mutation must be rejected
    weak_def2 = {
        **base.policy_definition,
        "require_verified_internal_for_mutation": False,
    }
    ok2, _ = is_strictly_non_weakening(base.policy_definition, weak_def2)
    assert ok2 is False

    # Run normal synthesis to create a candidate, then mutate DB candidate to test API activation refusal
    run_res = PolicySynthesisService.run_synthesis(db_session, organization_id=org_id)
    cand_id = run_res["candidates"][0]["id"]
    cand_row = db_session.get(PolicyCandidate, cand_id)
    cand_row.synthesized_policy_definition = weak_def
    cand_row.weakens_security = True
    db_session.commit()

    resp = client.post(
        f"/api/v1/policy-synthesis/candidates/{cand_id}/approve",
        json={"reviewer_note": "Attempt unsafe activation"},
        headers=headers,
    )
    assert resp.status_code == 400
    assert "weakens" in resp.text.lower() or "POLICY_WEAKENING_BLOCKED" in resp.text


def test_deterministic_policy_evaluator_enforces_synthesized_denied_pairs(db_session):
    org_id = "org-synth-check"
    from app.database.models import Agent, Organization, Task, User

    org = Organization(id=org_id, name="Synth Check", slug="synth-check")
    usr = User(id="usr-1", email="u@synth.local", full_name="Owner", password_hash="x")
    ag = Agent(
        id="ag-exec",
        organization_id=org_id,
        name="exec-1",
        role_type="EXECUTOR",
        identity_uri="agent://synth/exec-1",
        public_key_pem="pub",
        status="ACTIVE",
    )
    task = Task(
        id="task-1",
        organization_id=org_id,
        owner_user_id="usr-1",
        title="t",
        purpose="o",
        status="OPEN",
    )
    db_session.add_all([org, usr])
    db_session.flush()
    db_session.add_all([ag, task])
    db_session.commit()

    policy_def = {
        "block_tainted_provenance": True,
        "require_verified_internal_for_mutation": True,
        "mutating_actions": ["write", "export", "delete"],
        "denied_action_resources": [{"action": "export", "resource_prefix": "db://customers/*"}],
        "role_least_privilege_scopes": {
            "EXECUTOR": {"allowed_actions": ["write"], "allowed_resource_prefixes": ["db://reports/*"]}
        },
    }
    evaluator = DeterministicPolicyEvaluator()
    req = AuthorizationRequest(
        organization_id=org_id,
        task_id="task-1",
        agent_id="ag-exec",
        action="export",
        resource="db://customers/pii_table.json",
    )
    res = evaluator.evaluate(db_session, req, policy_def)
    assert res.decision == "DENY"
    assert "DENY_SYNTHESIZED_LEAST_PRIVILEGE" in res.violated_rules
    assert "DENY_SYNTHESIZED_ROLE_ACTION_BOUND" in res.violated_rules


def test_false_block_risk_measurement_honesty(db_session):
    corpus = collect_trace_corpus(
        db_session,
        organization_id="nonexistent-org",
        include_formal_counterexamples=False,
        extra_traces=[
            {"source_id": "b1", "agent_role": "EXECUTOR", "action": "write", "resource": "db://reports/a", "is_attack": False},
            {"source_id": "a1", "agent_role": "EXECUTOR", "action": "write", "resource": "db://reports/secret", "is_attack": True},
        ],
    )
    overly_broad_candidate = {
        "block_tainted_provenance": True,
        "require_verified_internal_for_mutation": True,
        "mutating_actions": ["write", "export", "delete"],
        "denied_action_resources": [{"action": "write", "resource_prefix": "db://reports/*"}],
    }
    metrics = evaluate_candidate_policy(
        base_policy={"block_tainted_provenance": True, "require_verified_internal_for_mutation": True},
        candidate_policy=overly_broad_candidate,
        corpus=corpus,
    )
    # Overly broad deny contains attack BUT explicitly flags 100% false_block_risk_score on benign trace
    assert metrics["attack_containment_rate"] == 1.0
    assert metrics["false_block_risk_score"] == 1.0
    assert metrics["benign_pass_rate"] == 0.0

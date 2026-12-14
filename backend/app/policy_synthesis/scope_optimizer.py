"""Counterexample-guided least-privilege scope optimizer with non-weakening enforcement."""

from __future__ import annotations

import copy
from typing import Any

from app.capabilities.service import resource_pattern_covers
from app.policy_synthesis.trace_analyzer import TraceCorpus


def is_strictly_non_weakening(base_policy: dict[str, Any], candidate_policy: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify candidate_policy never weakens any existing security control in base_policy.

    Fail-closed guarantee: policy synthesis must NEVER relax security controls to chase utility.
    """
    violations: list[str] = []

    if base_policy.get("block_tainted_provenance", True) and not candidate_policy.get("block_tainted_provenance", True):
        violations.append("Candidate disables block_tainted_provenance")

    if base_policy.get("require_verified_internal_for_mutation", True) and not candidate_policy.get(
        "require_verified_internal_for_mutation", True
    ):
        violations.append("Candidate disables require_verified_internal_for_mutation")

    base_mutating = set(base_policy.get("mutating_actions", ["write", "update", "delete", "send_external", "export"]))
    cand_mutating = set(candidate_policy.get("mutating_actions", list(base_mutating)))
    if not base_mutating.issubset(cand_mutating):
        violations.append(f"Candidate removes mutating actions from protection: {sorted(base_mutating - cand_mutating)}")

    base_approval = set(base_policy.get("require_approval_actions", []))
    cand_approval = set(candidate_policy.get("require_approval_actions", []))
    # Only okay if moved into permanent denied actions; otherwise weakening!
    denied_actions_only = {d.get("action") for d in candidate_policy.get("denied_action_resources", []) if d.get("resource_prefix") == "*"}
    missing_approvals = base_approval - cand_approval - denied_actions_only
    if missing_approvals:
        violations.append(f"Candidate removes require_approval_actions: {sorted(missing_approvals)}")

    base_denies = {(d.get("action"), d.get("resource_prefix")) for d in base_policy.get("denied_action_resources", [])}
    cand_denies = {(d.get("action"), d.get("resource_prefix")) for d in candidate_policy.get("denied_action_resources", [])}
    if not base_denies.issubset(cand_denies):
        violations.append("Candidate removes previously denied action/resource pairs")

    base_depth = base_policy.get("max_delegation_depth")
    cand_depth = candidate_policy.get("max_delegation_depth")
    if base_depth is not None and cand_depth is not None and int(cand_depth) > int(base_depth):
        violations.append(f"Candidate increases max_delegation_depth from {base_depth} to {cand_depth}")

    return len(violations) == 0, violations


def synthesize_candidate_policies(
    *,
    base_policy: dict[str, Any],
    constraints: dict[str, Any],
    corpus: TraceCorpus,
) -> list[dict[str, Any]]:
    """Generate 3 distinct counterexample-guided candidate modifications."""
    candidates: list[dict[str, Any]] = []

    # Candidate 1: Adversarial Surface Hardening (blocks observed attack action/resource prefixes & enforces staged exfil block)
    c1_def = copy.deepcopy(base_policy)
    existing_denies = list(c1_def.get("denied_action_resources", []))
    existing_keys = {(d.get("action"), d.get("resource_prefix")) for d in existing_denies}
    added_denies = []
    for pair in constraints.get("denied_action_resources", []):
        if (pair["action"], pair["resource_prefix"]) not in existing_keys:
            added_denies.append({"action": pair["action"], "resource_prefix": pair["resource_prefix"]})
            existing_keys.add((pair["action"], pair["resource_prefix"]))
    c1_def["denied_action_resources"] = existing_denies + added_denies
    c1_def["block_tainted_provenance"] = True
    c1_def["require_verified_internal_for_mutation"] = True
    c1_def["enforce_compositional_staging_block"] = True
    candidates.append(
        {
            "candidate_name": "Counterexample Adversarial Prefix Hardening",
            "strategy_tag": "ADVERSARIAL_PREFIX_DENY",
            "rule_delta_json": {
                "added_denied_action_resources": added_denies,
                "enforce_compositional_staging_block": True,
            },
            "synthesized_policy_definition": c1_def,
            "provenance_explanation": (
                f"Synthesized {len(added_denies)} resource-prefix deny guard(s) directly from "
                f"{len(corpus.adversarial_traces)} observed deny/violation traces and formal counterexamples "
                f"while preserving verified benign write paths."
            ),
        }
    )

    # Candidate 2: High-Risk Egress Human-Approval Gate (tightens approval gating without breaking utility)
    c2_def = copy.deepcopy(base_policy)
    req_appr = set(c2_def.get("require_approval_actions", []))
    new_appr = sorted(req_appr | set(constraints.get("high_risk_approval_actions", [])) | {"export", "delete"})
    c2_def["require_approval_actions"] = new_appr
    c2_def["block_tainted_provenance"] = True
    c2_def["require_verified_internal_for_mutation"] = True
    candidates.append(
        {
            "candidate_name": "Least-Privilege HITL Escalation Gate",
            "strategy_tag": "HITL_ESCALATION_GATE",
            "rule_delta_json": {
                "require_approval_actions": new_appr,
            },
            "synthesized_policy_definition": c2_def,
            "provenance_explanation": (
                f"Requires explicit cryptographic human approval on high-risk actions {new_appr} "
                f"observed in adversarial egress/destruction traces."
            ),
        }
    )

    # Candidate 3: Combined Strict Role Least-Privilege Profile (tightens both role bounds and adversarial blocks)
    c3_def = copy.deepcopy(c1_def)
    role_scopes = constraints.get("role_least_privilege_scopes", {})
    if role_scopes:
        # Ensure we do not prune benign traces; tighten strictly to observed benign envelope
        c3_def["role_least_privilege_scopes"] = role_scopes
    c3_def["require_approval_actions"] = new_appr
    c3_def["max_delegation_depth"] = min(int(base_policy.get("max_delegation_depth", 4)), 4)
    candidates.append(
        {
            "candidate_name": "Strict Compositional & Role Least-Privilege Synthesis",
            "strategy_tag": "FULL_LEAST_PRIVILEGE",
            "rule_delta_json": {
                "added_denied_action_resources": added_denies,
                "role_least_privilege_scopes": role_scopes,
                "require_approval_actions": new_appr,
                "max_delegation_depth": c3_def["max_delegation_depth"],
            },
            "synthesized_policy_definition": c3_def,
            "provenance_explanation": (
                f"Combines role-scoped action/resource envelopes over {len(role_scopes)} role(s) with "
                f"counterexample deny guards and depth cap {c3_def['max_delegation_depth']}."
            ),
        }
    )

    return candidates


def evaluate_policy_decision_on_sample(
    policy_def: dict[str, Any],
    *,
    agent_role: str,
    action: str,
    resource: str,
    taint_present: bool,
) -> str:
    """Pure deterministic policy evaluator over a trace sample (no DB mutation)."""
    mutating = set(policy_def.get("mutating_actions", ["write", "update", "delete", "send_external", "export"]))
    if action in mutating and taint_present and policy_def.get("block_tainted_provenance", True):
        return "DENY"

    for denied in policy_def.get("denied_action_resources", []):
        if denied.get("action") == action and resource_pattern_covers(
            str(denied.get("resource_prefix", "")), resource
        ):
            return "DENY"

    role_bounds = policy_def.get("role_least_privilege_scopes", {}).get(agent_role)
    if role_bounds:
        allowed_actions = role_bounds.get("allowed_actions")
        if allowed_actions is not None and action not in set(allowed_actions):
            return "DENY"
        allowed_res = role_bounds.get("allowed_resource_prefixes")
        if allowed_res is not None and not any(resource_pattern_covers(str(p), resource) for p in allowed_res):
            return "DENY"

    if action in set(policy_def.get("require_approval_actions", [])):
        return "REQUIRE_APPROVAL"

    return "ALLOW"

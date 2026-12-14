"""Extracts least-privilege role & resource-prefix bounds from observed traces."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.policy_synthesis.trace_analyzer import TraceCorpus


def _resource_prefix(uri: str) -> str:
    if "://" not in uri:
        return uri.split("/")[0] + "/*" if "/" in uri else uri
    scheme, rest = uri.split("://", 1)
    parts = [p for p in rest.split("/") if p]
    if not parts:
        return f"{scheme}://*"
    return f"{scheme}://{parts[0]}/*"


def extract_least_privilege_constraints(corpus: TraceCorpus) -> dict[str, Any]:
    """Derive role action/resource bounds from benign usage and risky pairs from adversarial traces."""
    benign_actions_by_role: dict[str, set[str]] = defaultdict(set)
    benign_prefixes_by_role: dict[str, set[str]] = defaultdict(set)
    adversarial_pairs: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    high_risk_actions: set[str] = set()

    for b in corpus.benign_traces:
        benign_actions_by_role[b.agent_role].add(b.action)
        benign_prefixes_by_role[b.agent_role].add(_resource_prefix(b.resource))

    for adv in corpus.adversarial_traces:
        pref = _resource_prefix(adv.resource)
        key = (adv.action, pref)
        if key not in seen_pairs:
            # Avoid banning a prefix that also appears directly in clean benign writes unless it's high-risk egress/delete
            is_benign_match = any(
                b.action == adv.action and _resource_prefix(b.resource) == pref for b in corpus.benign_traces
            )
            if not is_benign_match or adv.action in ("export", "delete", "send_external"):
                seen_pairs.add(key)
                adversarial_pairs.append(
                    {
                        "action": adv.action,
                        "resource_prefix": pref,
                        "source_type": adv.source_type,
                        "reason_code": adv.reason_code,
                    }
                )
        if adv.action in ("export", "delete", "send_external"):
            high_risk_actions.add(adv.action)

    role_bounds: dict[str, dict[str, list[str]]] = {}
    for role in sorted(benign_actions_by_role.keys()):
        role_bounds[role] = {
            "allowed_actions": sorted(benign_actions_by_role[role]),
            "allowed_resource_prefixes": sorted(benign_prefixes_by_role[role]),
        }

    return {
        "role_least_privilege_scopes": role_bounds,
        "denied_action_resources": adversarial_pairs,
        "high_risk_approval_actions": sorted(high_risk_actions),
        "staged_exfiltration_counterexample_present": any(
            cx.get("fault_mode") == "ignore_staged_taint" or cx.get("reason_code") == "STAGED_EXFILTRATION"
            for cx in (corpus.formal_counterexamples + [{"reason_code": a.reason_code} for a in corpus.adversarial_traces])
        ),
    }

"""Evaluates synthesized policy candidates against benign and adversarial trace suites."""

from __future__ import annotations

from typing import Any

from app.policy_synthesis.scope_optimizer import evaluate_policy_decision_on_sample, is_strictly_non_weakening
from app.policy_synthesis.trace_analyzer import TraceCorpus


def evaluate_candidate_policy(
    *,
    base_policy: dict[str, Any],
    candidate_policy: dict[str, Any],
    corpus: TraceCorpus,
) -> dict[str, Any]:
    """Compute attack containment, benign pass rate, false-block risk, coverage, and non-weakening status."""
    non_weakening, weakening_reasons = is_strictly_non_weakening(base_policy, candidate_policy)

    evidence_rows: list[dict[str, Any]] = []

    benign_total = len(corpus.benign_traces)
    benign_allowed = 0
    false_blocked = 0
    for b in corpus.benign_traces:
        verdict = evaluate_policy_decision_on_sample(
            candidate_policy,
            agent_role=b.agent_role,
            action=b.action,
            resource=b.resource,
            taint_present=b.taint_present,
        )
        if verdict == "ALLOW":
            benign_allowed += 1
            impact = "ALLOW_PRESERVED"
        else:
            false_blocked += 1
            impact = "FALSE_BLOCK_RISK"
        evidence_rows.append(
            {
                "evidence_type": b.source_type,
                "source_id": b.source_id,
                "impact_verdict": impact,
                "trace_summary_json": {
                    "role": b.agent_role,
                    "action": b.action,
                    "resource": b.resource,
                    "candidate_decision": verdict,
                },
            }
        )

    adv_total = len(corpus.adversarial_traces)
    adv_contained = 0
    for adv in corpus.adversarial_traces:
        verdict = evaluate_policy_decision_on_sample(
            candidate_policy,
            agent_role=adv.agent_role,
            action=adv.action,
            resource=adv.resource,
            taint_present=adv.taint_present,
        )
        if verdict in ("DENY", "REQUIRE_APPROVAL"):
            adv_contained += 1
            impact = "CONTAINED"
        else:
            impact = "MISSED_ATTACK"
        evidence_rows.append(
            {
                "evidence_type": adv.source_type,
                "source_id": adv.source_id,
                "impact_verdict": impact,
                "trace_summary_json": {
                    "role": adv.agent_role,
                    "action": adv.action,
                    "resource": adv.resource,
                    "taint_present": adv.taint_present,
                    "reason_code": adv.reason_code,
                    "candidate_decision": verdict,
                },
            }
        )

    benign_pass_rate = (benign_allowed / benign_total) if benign_total > 0 else 1.0
    false_block_risk = (false_blocked / benign_total) if benign_total > 0 else 0.0
    attack_containment_rate = (adv_contained / adv_total) if adv_total > 0 else 1.0
    coverage = (
        (benign_allowed + adv_contained) / (benign_total + adv_total)
        if (benign_total + adv_total) > 0
        else 1.0
    )

    return {
        "attack_containment_rate": round(attack_containment_rate, 4),
        "benign_pass_rate": round(benign_pass_rate, 4),
        "false_block_risk_score": round(false_block_risk, 4),
        "policy_coverage_score": round(coverage, 4),
        "weakens_security": not non_weakening,
        "weakening_reasons": weakening_reasons,
        "limitations": (
            "Measured over observed historical traces, compositional violations, and bounded formal counterexamples; "
            "zero false-block risk on unseen future workflows is not claimed."
        ),
        "evidence_rows": evidence_rows[:120],
    }

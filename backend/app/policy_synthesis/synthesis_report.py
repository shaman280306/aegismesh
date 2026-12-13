"""Structured provenance and comparison report generator for Policy Synthesis."""

from __future__ import annotations

from typing import Any


def build_synthesis_report(*, run: dict[str, Any], candidates: list[dict[str, Any]]) -> dict[str, Any]:
    recommended = None
    safe_candidates = [c for c in candidates if not c.get("weakens_security", False)]
    if safe_candidates:
        recommended = max(
            safe_candidates,
            key=lambda c: (c["attack_containment_rate"] - c["false_block_risk_score"], c["policy_coverage_score"]),
        )
    return {
        "run_id": run["id"],
        "traces_analyzed": run["trace_count_analyzed"],
        "benign_traces": run["benign_trace_count"],
        "adversarial_traces": run["adversarial_trace_count"],
        "formal_counterexamples_used": run["formal_counterexamples_used"],
        "human_approval_required": True,
        "recommended_candidate_id": recommended["id"] if recommended else None,
        "recommended_candidate_name": recommended["candidate_name"] if recommended else None,
        "candidates": candidates,
        "methodology_limitations": (
            "Synthesis optimizes least-privilege envelopes strictly against observed historical traces and bounded "
            "counterexamples. It enforces monotonicity (no weakening of base security controls) and requires "
            "explicit human operator approval prior to activation."
        ),
    }

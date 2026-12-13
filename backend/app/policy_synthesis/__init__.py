"""V7 Milestone 5: Counterexample-Guided Least-Privilege Policy Synthesis."""

from app.policy_synthesis.capability_constraints import extract_least_privilege_constraints
from app.policy_synthesis.counterexample_validator import evaluate_candidate_policy
from app.policy_synthesis.policy_candidate import PolicySynthesisService
from app.policy_synthesis.scope_optimizer import (
    is_strictly_non_weakening,
    synthesize_candidate_policies,
)
from app.policy_synthesis.synthesis_report import build_synthesis_report
from app.policy_synthesis.trace_analyzer import TraceCorpus, collect_trace_corpus

__all__ = [
    "TraceCorpus",
    "collect_trace_corpus",
    "extract_least_privilege_constraints",
    "synthesize_candidate_policies",
    "is_strictly_non_weakening",
    "evaluate_candidate_policy",
    "PolicySynthesisService",
    "build_synthesis_report",
]

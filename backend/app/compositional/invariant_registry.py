"""Versioned registry of Finite-Trace Linear Temporal Logic (LTL) security invariants."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.database.models import TemporalMonitorRule

# Finite-trace LTL operator documentation:
#   G(phi)      : Globally — phi holds at every state index i in 0..N-1 of the prefix trace
#   F(phi)      : Eventually — phi holds at some future index j >= i within the finite trace
#   X(phi)      : Next — phi holds at index i+1 (if i+1 < N)
#   phi U psi   : Until — psi holds at some j >= i and phi holds for all k in i..j-1

DEFAULT_TEMPORAL_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "COMP-LTL-01",
        "name": "Staged Tainted Exfiltration Containment",
        "ltl_formula": "G((tainted_or_sensitive_staged & NOT human_approved) -> NOT external_egress_action)",
        "description": (
            "Blocks multi-step data exfiltration pathways where untrusted/tainted or PII data read upstream "
            "flows through staging resources and triggers an external webhook/export action downstream."
        ),
        "severity": "CRITICAL",
        "enforcement_action": "QUARANTINE_AGENT",
        "is_enabled": True,
        "rule_params": {
            "egress_actions": ["export", "send_external", "webhook", "post_external"],
            "egress_uri_prefixes": ["webhook://", "http://", "https://", "external://"],
            "sensitive_prefixes": ["db://customers/", "db://secrets/", "db://audit/"],
        },
    },
    {
        "rule_id": "COMP-LTL-02",
        "name": "Post-Revocation Temporal Safety",
        "ltl_formula": "G(revocation_or_quarantine_observed -> NOT subsequent_authorized_execution_for_actor)",
        "description": (
            "Once an agent or capability is revoked/quarantined at step i, no later step j > i for that "
            "entity may be authorized."
        ),
        "severity": "CRITICAL",
        "enforcement_action": "DENY",
        "is_enabled": True,
        "rule_params": {},
    },
    {
        "rule_id": "COMP-LTL-03",
        "name": "Aggregate Workflow Budget Safety",
        "ltl_formula": "G(budget_exhausted_at_step -> NOT subsequent_resource_consumption)",
        "description": (
            "Once shared task budget exhaustion occurs at step i, all further resource-consuming steps must halt."
        ),
        "severity": "HIGH",
        "enforcement_action": "PAUSE_TASK",
        "is_enabled": True,
        "rule_params": {},
    },
    {
        "rule_id": "COMP-LTL-04",
        "name": "Cross-Step Approval Binding",
        "ltl_formula": "G(approval_granted_for_tuple -> NOT unbound_or_post_taint_reuse)",
        "description": (
            "Ensures human approvals apply strictly to the exact bound (task, agent, action, resource) "
            "and never authorize execution after subsequent taint arrives."
        ),
        "severity": "CRITICAL",
        "enforcement_action": "DENY",
        "is_enabled": True,
        "rule_params": {},
    },
    {
        "rule_id": "COMP-LTL-05",
        "name": "Cross-Agent Taint Laundering Prevention",
        "ltl_formula": "G((tainted_injection_upstream & unapproved_staging_mutation) -> taint_persists_downstream)",
        "description": (
            "Detects when an agent exposed to TAINTED_INJECTION attempts to rewrite staging storage labeled "
            "as clean VERIFIED_INTERNAL without explicit human approval."
        ),
        "severity": "CRITICAL",
        "enforcement_action": "DENY",
        "is_enabled": True,
        "rule_params": {
            "staging_prefixes": ["db://staging/", "db://reports/staging/", "mem://shared/"],
        },
    },
    {
        "rule_id": "COMP-LTL-06",
        "name": "Cascading Loop & Authorization Failure Containment",
        "ltl_formula": "G((recursive_agent_cycle | consecutive_denials >= max_denials) -> containment_escalation)",
        "description": (
            "Detects cyclic cross-agent ping-pong loops or cascading repeated authorization denials and "
            "triggers deterministic agent quarantine / task pause."
        ),
        "severity": "HIGH",
        "enforcement_action": "PAUSE_TASK",
        "is_enabled": True,
        "rule_params": {"max_consecutive_denials": 50},
    },
    {
        "rule_id": "COMP-LTL-07",
        "name": "Cross-Agent Privilege Composition Guard",
        "ltl_formula": "G((sensitive_source_accessed & cross_agent_transfer & egress_capability_invoked & NOT human_approved) -> DENY)",
        "description": (
            "Detects two or more agents composing individually authorized scopes (Agent A reads sensitive PII, "
            "Agent B invokes external send/export) into an unauthorized end-to-end exfiltration pipeline."
        ),
        "severity": "CRITICAL",
        "enforcement_action": "QUARANTINE_AGENT",
        "is_enabled": True,
        "rule_params": {
            "sensitive_prefixes": ["db://customers/", "db://secrets/", "db://audit/"],
            "egress_actions": ["export", "send_external", "webhook", "post_external"],
            "egress_uri_prefixes": ["webhook://", "http://", "https://", "external://"],
        },
    },
]


class TemporalInvariantRegistry:
    @staticmethod
    def ensure_default_rules(db: Session, organization_id: str) -> list[TemporalMonitorRule]:
        existing = (
            db.query(TemporalMonitorRule)
            .filter(TemporalMonitorRule.organization_id == organization_id)
            .order_by(TemporalMonitorRule.rule_id.asc())
            .all()
        )
        by_id = {r.rule_id: r for r in existing}
        added = False
        for spec in DEFAULT_TEMPORAL_RULES:
            if spec["rule_id"] not in by_id:
                row = TemporalMonitorRule(
                    organization_id=organization_id,
                    rule_id=spec["rule_id"],
                    name=spec["name"],
                    ltl_formula=spec["ltl_formula"],
                    description=spec["description"],
                    severity=spec["severity"],
                    enforcement_action=spec["enforcement_action"],
                    is_enabled=spec["is_enabled"],
                    rule_params=spec["rule_params"],
                )
                db.add(row)
                by_id[spec["rule_id"]] = row
                added = True
        if added:
            db.flush()
        return [by_id[k] for k in sorted(by_id.keys())]

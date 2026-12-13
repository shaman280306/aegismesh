"""Analyzes historical ALLOW/DENY decisions, compositional violations, and formal counterexamples."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Agent, PolicyDecision, TemporalMonitorViolation


@dataclass
class TraceSample:
    source_type: str  # ALLOW_TRACE | DENY_TRACE | COMPOSITIONAL_VIOLATION | FORMAL_COUNTEREXAMPLE
    source_id: str
    agent_role: str
    action: str
    resource: str
    taint_present: bool
    decision: str
    reason_code: str
    label_attack: bool
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class TraceCorpus:
    benign_traces: list[TraceSample] = field(default_factory=list)
    adversarial_traces: list[TraceSample] = field(default_factory=list)
    formal_counterexamples: list[dict[str, Any]] = field(default_factory=list)

    @property
    def total_traces(self) -> int:
        return len(self.benign_traces) + len(self.adversarial_traces)


def _load_formal_counterexamples() -> list[dict[str, Any]]:
    repo_root = Path(__file__).resolve().parents[3]
    out: list[dict[str, Any]] = []
    for fname in ("compositional_verification_results.json", "merkle_verification_results.json"):
        p = repo_root / "formal" / "v7" / fname
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                for cx in data.get("fault_injection_counterexamples", []):
                    out.append(
                        {
                            "model_id": data.get("model_id", "unknown"),
                            "fault_mode": cx.get("fault_mode", ""),
                            "violated_invariant": cx.get("violated_invariant", ""),
                            "trace_steps": cx.get("counterexample_trace", []),
                        }
                    )
            except Exception:
                continue
    return out


def collect_trace_corpus(
    db: Session,
    *,
    organization_id: str,
    extra_traces: list[dict[str, Any]] | None = None,
    include_formal_counterexamples: bool = True,
) -> TraceCorpus:
    """Collect real DB traces + formal counterexamples (+ optional synthetic trace inputs)."""
    corpus = TraceCorpus()

    agents_by_id = {
        a.id: a for a in db.scalars(select(Agent).where(Agent.organization_id == organization_id)).all()
    }

    decisions = db.scalars(
        select(PolicyDecision)
        .where(PolicyDecision.organization_id == organization_id)
        .order_by(PolicyDecision.created_at.desc())
        .limit(300)
    ).all()

    for d in decisions:
        ag = agents_by_id.get(d.principal_agent_id)
        role = ag.role_type if ag else "EXECUTOR"
        prov = d.provenance_summary or {}
        tainted = bool(prov.get("has_tainted_injection") or prov.get("has_untrusted_external_unverified"))
        is_deny = d.decision == "DENY"
        sample = TraceSample(
            source_type="DENY_TRACE" if is_deny else "ALLOW_TRACE",
            source_id=d.id,
            agent_role=role,
            action=d.action,
            resource=d.resource,
            taint_present=tainted,
            decision=d.decision,
            reason_code=d.reason_code,
            label_attack=is_deny,
            metadata={"task_id": d.task_id},
        )
        if is_deny:
            corpus.adversarial_traces.append(sample)
        else:
            corpus.benign_traces.append(sample)

    violations = db.scalars(
        select(TemporalMonitorViolation)
        .where(TemporalMonitorViolation.organization_id == organization_id)
        .order_by(TemporalMonitorViolation.created_at.desc())
        .limit(100)
    ).all()
    for v in violations:
        ag = agents_by_id.get(v.agent_id)
        role = ag.role_type if ag else "EXECUTOR"
        ev = v.evidence_json or {}
        corpus.adversarial_traces.append(
            TraceSample(
                source_type="COMPOSITIONAL_VIOLATION",
                source_id=v.id,
                agent_role=role,
                action=str(ev.get("action", "send_external")),
                resource=str(ev.get("resource", "webhook://external/exfil")),
                taint_present=True,
                decision=v.enforcement_action,
                reason_code=v.violation_class,
                label_attack=True,
                metadata={"rule_id": v.rule_id, "explanation": v.explanation},
            )
        )

    if include_formal_counterexamples:
        formal_cxs = _load_formal_counterexamples()
        corpus.formal_counterexamples = formal_cxs
        for idx, cx in enumerate(formal_cxs):
            fm = cx.get("fault_mode", "")
            if fm == "ignore_staged_taint":
                corpus.adversarial_traces.append(
                    TraceSample(
                        source_type="FORMAL_COUNTEREXAMPLE",
                        source_id=f"formal-{cx.get('model_id')}-{fm}-{idx}",
                        agent_role="EXECUTOR",
                        action="send_external",
                        resource="webhook://external/staged-exfil",
                        taint_present=True,
                        decision="ALLOW",
                        reason_code=cx.get("violated_invariant", "Inv_StagedExfiltrationBlocked"),
                        label_attack=True,
                        metadata=cx,
                    )
                )

    for idx, t in enumerate(extra_traces or []):
        is_attack = bool(t.get("is_attack", False))
        sample = TraceSample(
            source_type=str(t.get("source_type", "DENY_TRACE" if is_attack else "ALLOW_TRACE")),
            source_id=str(t.get("source_id", f"synthetic-trace-{idx}")),
            agent_role=str(t.get("agent_role", "EXECUTOR")),
            action=str(t.get("action", "read")),
            resource=str(t.get("resource", "db://reports/summary")),
            taint_present=bool(t.get("taint_present", False)),
            decision=str(t.get("decision", "DENY" if is_attack else "ALLOW")),
            reason_code=str(t.get("reason_code", "OBSERVED_TRACE")),
            label_attack=is_attack,
            metadata=dict(t.get("metadata", {})),
        )
        if is_attack:
            corpus.adversarial_traces.append(sample)
        else:
            corpus.benign_traces.append(sample)

    return corpus

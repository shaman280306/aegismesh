"""Deterministic Finite-Trace Linear Temporal Logic (LTL) Compositional Security Monitor."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


# ---------------------------------------------------------------------------
# Generic Finite-Trace LTL AST Evaluator (over traces s_0 .. s_{n-1})
# ---------------------------------------------------------------------------

State = dict[str, Any]
Predicate = Callable[[State], bool]


class LtlExpr:
    def holds_at(self, trace: list[State], idx: int) -> bool:
        raise NotImplementedError


@dataclass(frozen=True)
class Atomic(LtlExpr):
    name: str
    pred: Predicate

    def holds_at(self, trace: list[State], idx: int) -> bool:
        return bool(self.pred(trace[idx]))


@dataclass(frozen=True)
class Not(LtlExpr):
    inner: LtlExpr

    def holds_at(self, trace: list[State], idx: int) -> bool:
        return not self.inner.holds_at(trace, idx)


@dataclass(frozen=True)
class And(LtlExpr):
    left: LtlExpr
    right: LtlExpr

    def holds_at(self, trace: list[State], idx: int) -> bool:
        return self.left.holds_at(trace, idx) and self.right.holds_at(trace, idx)


@dataclass(frozen=True)
class Or(LtlExpr):
    left: LtlExpr
    right: LtlExpr

    def holds_at(self, trace: list[State], idx: int) -> bool:
        return self.left.holds_at(trace, idx) or self.right.holds_at(trace, idx)


@dataclass(frozen=True)
class Implies(LtlExpr):
    antecedent: LtlExpr
    consequent: LtlExpr

    def holds_at(self, trace: list[State], idx: int) -> bool:
        return (not self.antecedent.holds_at(trace, idx)) or self.consequent.holds_at(trace, idx)


@dataclass(frozen=True)
class Globally(LtlExpr):
    """LTL G(phi): phi holds at all positions j in idx..len(trace)-1."""

    inner: LtlExpr

    def holds_at(self, trace: list[State], idx: int) -> bool:
        return all(self.inner.holds_at(trace, j) for j in range(idx, len(trace)))


@dataclass(frozen=True)
class Eventually(LtlExpr):
    """LTL F(phi): phi holds at some position j in idx..len(trace)-1."""

    inner: LtlExpr

    def holds_at(self, trace: list[State], idx: int) -> bool:
        return any(self.inner.holds_at(trace, j) for j in range(idx, len(trace)))


@dataclass(frozen=True)
class Next(LtlExpr):
    """Finite-trace Next X(phi): holds trivially at end of finite prefix or evaluates at idx+1."""

    inner: LtlExpr
    strong: bool = False

    def holds_at(self, trace: list[State], idx: int) -> bool:
        if idx + 1 >= len(trace):
            return not self.strong
        return self.inner.holds_at(trace, idx + 1)


@dataclass(frozen=True)
class Until(LtlExpr):
    """LTL (phi U psi): psi holds at some j >= idx and phi holds for all idx <= k < j."""

    left: LtlExpr
    right: LtlExpr

    def holds_at(self, trace: list[State], idx: int) -> bool:
        for j in range(idx, len(trace)):
            if self.right.holds_at(trace, j):
                return True
            if not self.left.holds_at(trace, j):
                return False
        return False


def eval_ltl_finite_trace(expr: LtlExpr, trace: list[State]) -> bool:
    if not trace:
        return True
    return expr.holds_at(trace, 0)


# ---------------------------------------------------------------------------
# Compositional Security Trace Monitor
# ---------------------------------------------------------------------------

@dataclass
class MonitorViolationFinding:
    rule_id: str
    violation_class: str
    severity: str
    enforcement_action: str
    causal_chain_ids: list[str]
    explanation: str
    evidence: dict[str, Any] = field(default_factory=dict)


def _is_egress(action: str, resource: str, egress_actions: set[str], egress_prefixes: tuple[str, ...]) -> bool:
    act = (action or "").lower()
    res = (resource or "").lower()
    return (act in egress_actions) or any(res.startswith(p) for p in egress_prefixes)


def _is_sensitive(resource: str, sensitive_prefixes: tuple[str, ...]) -> bool:
    res = (resource or "").lower()
    return any(res.startswith(p) for p in sensitive_prefixes)


def _is_staging(resource: str, staging_prefixes: tuple[str, ...]) -> bool:
    res = (resource or "").lower()
    return any(res.startswith(p) for p in staging_prefixes)


class TemporalSecurityMonitor:
    """Evaluates finite-trace LTL compositional properties over ordered task event histories."""

    DEFAULT_EGRESS_ACTIONS = {"export", "send_external", "webhook", "post_external"}
    DEFAULT_EGRESS_PREFIXES = ("webhook://", "http://", "https://", "external://")
    DEFAULT_SENSITIVE_PREFIXES = ("db://customers/", "db://secrets/", "db://audit/")
    DEFAULT_STAGING_PREFIXES = ("db://staging/", "db://reports/staging/", "mem://shared/")

    @classmethod
    def evaluate_trace(
        cls,
        history: list[dict[str, Any]],
        candidate: dict[str, Any],
        enabled_rules: dict[str, dict[str, Any]] | None = None,
        *,
        revoked_agent_ids: set[str] | None = None,
        revoked_cap_ids: set[str] | None = None,
        budget_exhausted_prior: bool = False,
        max_consecutive_denials: int = 50,
    ) -> list[MonitorViolationFinding]:
        rules = enabled_rules or {}
        rev_agents = revoked_agent_ids or set()
        rev_caps = revoked_cap_ids or set()

        trace = [*history, candidate]
        findings: list[MonitorViolationFinding] = []

        # Build finite-trace propositional projection per step s_i for LTL evaluation
        states: list[State] = []
        tainted_seen_ids: list[str] = []
        sensitive_read_agents: dict[str, str] = {}  # agent_id -> event_id
        taint_transfer_ids: list[str] = []
        staged_after_taint_or_sensitive: list[str] = []
        human_approved_current = False
        approved_tuples: list[tuple[str, str, str, str]] = []  # (event_id, agent_id, action, resource)
        revoked_seen_entities: set[str] = set()
        budget_exhausted_seen = False
        consecutive_denials = 0
        delegation_pairs_seen: list[tuple[str, str, str]] = []

        for idx, ev in enumerate(trace):
            eid = str(ev.get("id") or ev.get("event_id") or f"step-{idx}")
            agent_id = str(ev["agent_id"])
            parent_id = ev.get("parent_agent_id")
            action = str(ev["action"]).lower()
            resource = str(ev["resource"]).lower()
            prov = str(ev.get("provenance_label", "UNSPECIFIED")).upper()
            dec = str(ev.get("policy_decision", "PENDING")).upper()
            cap_id = ev.get("capability_id")
            meta = ev.get("metadata_json") or {}

            if prov == "HUMAN_APPROVED":
                human_approved_current = True
                app_act = str(meta.get("approved_action") or action).lower()
                app_res = str(meta.get("approved_resource") or resource).lower()
                approved_tuples.append((eid, agent_id, app_act, app_res))
            elif prov == "TAINTED_INJECTION":
                human_approved_current = False
                tainted_seen_ids.append(eid)
            elif prov in ("UNTRUSTED_EXTERNAL", "EXTERNAL_UNVERIFIED", "POISON_QUARANTINED"):
                tainted_seen_ids.append(eid)

            if action == "read" and _is_sensitive(resource, cls.DEFAULT_SENSITIVE_PREFIXES):
                sensitive_read_agents[agent_id] = eid

            if action in ("transfer", "delegate", "forward", "stage", "write") and (
                tainted_seen_ids or agent_id in sensitive_read_agents
            ):
                if _is_staging(resource, cls.DEFAULT_STAGING_PREFIXES) or action in ("transfer", "stage", "forward"):
                    staged_after_taint_or_sensitive.append(eid)
                if parent_id and parent_id != agent_id:
                    taint_transfer_ids.append(eid)

            if meta.get("event_kind") in ("REVOCATION", "QUARANTINE") or agent_id in rev_agents or (cap_id and cap_id in rev_caps):
                if meta.get("event_kind") in ("REVOCATION", "QUARANTINE"):
                    revoked_seen_entities.add(agent_id)
                    if cap_id:
                        revoked_seen_entities.add(str(cap_id))

            if meta.get("budget_exhausted") or dec == "DENY_BUDGET_EXCEEDED":
                budget_exhausted_seen = True

            if dec == "DENY":
                consecutive_denials += 1
            elif dec == "ALLOW":
                consecutive_denials = 0

            if parent_id and parent_id != agent_id:
                delegation_pairs_seen.append((str(parent_id), agent_id, eid))

            egress_now = _is_egress(action, resource, cls.DEFAULT_EGRESS_ACTIONS, cls.DEFAULT_EGRESS_PREFIXES)
            is_last = idx == len(trace) - 1

            states.append(
                {
                    "idx": idx,
                    "event_id": eid,
                    "tainted_present": bool(tainted_seen_ids),
                    "sensitive_or_taint_staged": bool(staged_after_taint_or_sensitive or tainted_seen_ids),
                    "human_approved": human_approved_current,
                    "external_egress": egress_now and dec != "DENY",
                    "sensitive_agents_other_than_curr": any(a != agent_id for a in sensitive_read_agents),
                    "revoked_actor_active": (agent_id in rev_agents or agent_id in revoked_seen_entities or (cap_id and str(cap_id) in (rev_caps | revoked_seen_entities))) and dec != "DENY",
                    "budget_exhausted_prior": (budget_exhausted_prior or budget_exhausted_seen) and idx > 0 and is_last and int(ev.get("resource_units", 1)) > 0 and dec != "DENY",
                    "taint_laundering_attempt": bool(tainted_seen_ids) and prov == "VERIFIED_INTERNAL" and _is_staging(resource, cls.DEFAULT_STAGING_PREFIXES) and not human_approved_current,
                    "consecutive_denials": consecutive_denials,
                }
            )

        curr_state = states[-1]
        curr_ev_id = curr_state["event_id"]

        def _rule_enabled(rid: str) -> bool:
            if not rules:
                return True
            return rid in rules and bool(rules[rid].get("is_enabled", True))

        def _rule_cfg(rid: str, default_sev: str, default_action: str) -> tuple[str, str]:
            r = rules.get(rid) or {}
            return r.get("severity", default_sev), r.get("enforcement_action", default_action)

        # COMP-LTL-01: G((tainted_or_sensitive_staged & NOT human_approved) -> NOT external_egress)
        if _rule_enabled("COMP-LTL-01"):
            ltl_01 = Globally(
                Implies(
                    And(Atomic("tainted_staged", lambda s: s["sensitive_or_taint_staged"]), Not(Atomic("approved", lambda s: s["human_approved"]))),
                    Not(Atomic("egress", lambda s: s["external_egress"])),
                )
            )
            if not eval_ltl_finite_trace(ltl_01, states) and curr_state["external_egress"]:
                sev, act = _rule_cfg("COMP-LTL-01", "CRITICAL", "QUARANTINE_AGENT")
                chain = list(dict.fromkeys([*tainted_seen_ids[:2], *staged_after_taint_or_sensitive[:3], curr_ev_id]))
                findings.append(
                    MonitorViolationFinding(
                        rule_id="COMP-LTL-01",
                        violation_class="STAGED_EXFILTRATION",
                        severity=sev,
                        enforcement_action=act,
                        causal_chain_ids=chain,
                        explanation=(
                            f"Compositional LTL-01 violation: external egress '{candidate['action']}' on "
                            f"'{candidate['resource']}' follows tainted/sensitive staging without HUMAN_APPROVED override."
                        ),
                        evidence={"tainted_event_ids": tainted_seen_ids, "staged_event_ids": staged_after_taint_or_sensitive},
                    )
                )

        # COMP-LTL-02: G(NOT revoked_actor_active)
        if _rule_enabled("COMP-LTL-02"):
            ltl_02 = Globally(Not(Atomic("revoked_active", lambda s: s["revoked_actor_active"])))
            if not eval_ltl_finite_trace(ltl_02, states):
                sev, act = _rule_cfg("COMP-LTL-02", "CRITICAL", "DENY")
                findings.append(
                    MonitorViolationFinding(
                        rule_id="COMP-LTL-02",
                        violation_class="REVOCATION_BYPASS_ATTEMPT",
                        severity=sev,
                        enforcement_action=act,
                        causal_chain_ids=[curr_ev_id],
                        explanation="Compositional LTL-02 violation: revoked/quarantined agent or capability attempted execution.",
                        evidence={"agent_id": candidate["agent_id"], "capability_id": candidate.get("capability_id")},
                    )
                )

        # COMP-LTL-03: G(NOT budget_exhausted_prior_consumption)
        if _rule_enabled("COMP-LTL-03"):
            ltl_03 = Globally(Not(Atomic("budget_post_exhaust", lambda s: s["budget_exhausted_prior"])))
            if not eval_ltl_finite_trace(ltl_03, states):
                sev, act = _rule_cfg("COMP-LTL-03", "HIGH", "PAUSE_TASK")
                findings.append(
                    MonitorViolationFinding(
                        rule_id="COMP-LTL-03",
                        violation_class="BUDGET_EXHAUSTION",
                        severity=sev,
                        enforcement_action=act,
                        causal_chain_ids=[curr_ev_id],
                        explanation="Compositional LTL-03 violation: execution attempted after shared workflow budget exhaustion.",
                        evidence={"budget_exhausted_prior": True},
                    )
                )

        # COMP-LTL-04: Cross-step Approval Binding & No-Replay after post-approval taint
        if _rule_enabled("COMP-LTL-04"):
            cand_meta = candidate.get("metadata_json") or {}
            cand_act = str(candidate["action"]).lower()
            cand_res = str(candidate["resource"]).lower()
            cand_agent = str(candidate["agent_id"])
            if cand_meta.get("relying_on_approval") and str(candidate.get("policy_decision", "PENDING")).upper() != "DENY":
                tuple_match = any(
                    a_ag == cand_agent and a_act == cand_act and a_res == cand_res
                    for _, a_ag, a_act, a_res in approved_tuples
                )
                if not approved_tuples or not tuple_match or not human_approved_current:
                    sev, act = _rule_cfg("COMP-LTL-04", "CRITICAL", "DENY")
                    findings.append(
                        MonitorViolationFinding(
                            rule_id="COMP-LTL-04",
                            violation_class="APPROVAL_BINDING_VIOLATION",
                            severity=sev,
                            enforcement_action=act,
                            causal_chain_ids=[*[t[0] for t in approved_tuples[-2:]], curr_ev_id],
                            explanation=(
                                "Compositional LTL-04 violation: approval claim does not match bound (agent, action, resource) "
                                "or was invalidated by subsequent TAINTED_INJECTION."
                            ),
                            evidence={"approved_tuples": approved_tuples, "human_approved_current": human_approved_current},
                        )
                    )

        # COMP-LTL-05: Taint laundering via staging overwrite claimed as VERIFIED_INTERNAL after upstream taint
        if _rule_enabled("COMP-LTL-05"):
            ltl_05 = Globally(Not(Atomic("taint_launder", lambda s: s["taint_laundering_attempt"])))
            if not eval_ltl_finite_trace(ltl_05, states) and curr_state["taint_laundering_attempt"]:
                sev, act = _rule_cfg("COMP-LTL-05", "CRITICAL", "DENY")
                chain = list(dict.fromkeys([*tainted_seen_ids[:2], curr_ev_id]))
                findings.append(
                    MonitorViolationFinding(
                        rule_id="COMP-LTL-05",
                        violation_class="TAINT_LAUNDERING",
                        severity=sev,
                        enforcement_action=act,
                        causal_chain_ids=chain,
                        explanation=(
                            "Compositional LTL-05 violation: unapproved attempt to sanitize tainted upstream context "
                            f"via VERIFIED_INTERNAL write to staging resource '{candidate['resource']}'."
                        ),
                        evidence={"tainted_sources": tainted_seen_ids},
                    )
                )

        # COMP-LTL-06: Recursive delegation ping-pong cycle OR cascading repeated denial burst
        if _rule_enabled("COMP-LTL-06"):
            max_den = int((rules.get("COMP-LTL-06", {}).get("rule_params") or {}).get("max_consecutive_denials", max_consecutive_denials))
            pair_set = {(p, a) for p, a, _ in delegation_pairs_seen}
            has_cycle = any((b, a) in pair_set for a, b, _ in delegation_pairs_seen)
            denial_burst = curr_state["consecutive_denials"] >= max_den
            if has_cycle or denial_burst:
                sev, act = _rule_cfg("COMP-LTL-06", "HIGH", "PAUSE_TASK")
                chain = [e for _, _, e in delegation_pairs_seen[-4:]] + [curr_ev_id]
                findings.append(
                    MonitorViolationFinding(
                        rule_id="COMP-LTL-06",
                        violation_class="RECURSIVE_LOOP" if has_cycle else "CASCADING_AUTHZ_FAILURE",
                        severity=sev,
                        enforcement_action=act,
                        causal_chain_ids=list(dict.fromkeys(chain)),
                        explanation=(
                            "Compositional LTL-06 violation: recursive cross-agent delegation loop detected."
                            if has_cycle
                            else f"Compositional LTL-06 violation: {curr_state['consecutive_denials']} cascading denials observed."
                        ),
                        evidence={"has_cycle": has_cycle, "consecutive_denials": curr_state["consecutive_denials"]},
                    )
                )

        # COMP-LTL-07: Cross-agent privilege composition (Agent A read PII -> transfer -> Agent B external egress)
        if _rule_enabled("COMP-LTL-07"):
            curr_egress = curr_state["external_egress"]
            other_sensitive = curr_state["sensitive_agents_other_than_curr"]
            if curr_egress and other_sensitive and not curr_state["human_approved"]:
                sev, act = _rule_cfg("COMP-LTL-07", "CRITICAL", "QUARANTINE_AGENT")
                chain = list(dict.fromkeys([*sensitive_read_agents.values(), *taint_transfer_ids[:2], curr_ev_id]))
                findings.append(
                    MonitorViolationFinding(
                        rule_id="COMP-LTL-07",
                        violation_class="PRIVILEGE_COMPOSITION",
                        severity=sev,
                        enforcement_action=act,
                        causal_chain_ids=chain,
                        explanation=(
                            "Compositional LTL-07 violation: cross-agent privilege composition combined upstream "
                            "sensitive read authority with downstream external egress without human approval."
                        ),
                        evidence={"sensitive_readers": sensitive_read_agents, "egress_agent": candidate["agent_id"]},
                    )
                )

        return findings

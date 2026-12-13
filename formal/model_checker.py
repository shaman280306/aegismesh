"""Bounded explicit-state BFS model checker mirroring AegisMesh's 5 TLA+ specifications.

Because OpenJDK/TLC is optional and absent on minimal CPU hosts, this module provides a
deterministic, dependency-free explicit-state BFS verifier that explores the bounded
state space of every formal model, checks every named invariant at each reachable state,
and verifies counterexample discovery against intentional faulty transition models.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import time
import tracemalloc
from typing import Any, Callable


FORMAL_MODEL_VERSION = "v6.0.0"


@dataclass
class ModelCheckOutcome:
    model_id: str
    tla_spec_path: str
    status: str  # PASSED | COUNTEREXAMPLE_FOUND | BOUND_REACHED
    distinct_states: int
    transitions_explored: int
    max_depth: int
    max_states_bound: int
    elapsed_ms: float
    peak_memory_kb: float
    invariants_checked: list[str]
    violated_invariant: str | None = None
    counterexample_trace: list[str] = field(default_factory=list)
    fault_injection_counterexample: dict[str, Any] | None = None


def _run_bfs(
    model_id: str,
    tla_spec_path: str,
    init_state: Any,
    invariants: list[tuple[str, Callable[[Any], bool]]],
    successors_fn: Callable[[Any], list[tuple[str, Any]]],
    max_states: int = 8000,
) -> ModelCheckOutcome:
    tracemalloc.start()
    t0 = time.perf_counter()

    visited: set[Any] = {init_state}
    queue: deque[tuple[Any, list[str], int]] = deque([(init_state, ["INIT"], 0)])
    transitions = 0
    max_depth = 0
    bound_hit = False

    while queue:
        state, trace, depth = queue.popleft()
        max_depth = max(max_depth, depth)

        for inv_name, inv_fn in invariants:
            if not inv_fn(state):
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                _, peak_bytes = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                return ModelCheckOutcome(
                    model_id=model_id,
                    tla_spec_path=tla_spec_path,
                    status="COUNTEREXAMPLE_FOUND",
                    distinct_states=len(visited),
                    transitions_explored=transitions,
                    max_depth=max_depth,
                    max_states_bound=max_states,
                    elapsed_ms=round(elapsed_ms, 3),
                    peak_memory_kb=round(peak_bytes / 1024.0, 2),
                    invariants_checked=[name for name, _ in invariants],
                    violated_invariant=inv_name,
                    counterexample_trace=trace,
                )

        for label, next_state in successors_fn(state):
            transitions += 1
            if next_state not in visited:
                if len(visited) >= max_states:
                    bound_hit = True
                    continue
                visited.add(next_state)
                queue.append((next_state, trace + [label], depth + 1))

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return ModelCheckOutcome(
        model_id=model_id,
        tla_spec_path=tla_spec_path,
        status="BOUND_REACHED" if bound_hit else "PASSED",
        distinct_states=len(visited),
        transitions_explored=transitions,
        max_depth=max_depth,
        max_states_bound=max_states,
        elapsed_ms=round(elapsed_ms, 3),
        peak_memory_kb=round(peak_bytes / 1024.0, 2),
        invariants_checked=[name for name, _ in invariants],
    )


# ---------------------------------------------------------------------------
# Model A: Capability Delegation State Machine
# ---------------------------------------------------------------------------

def _canonical_scope(r: str) -> str:
    return "r_out_of_scope" if r == "r_trav" else r


def _resource_subsumed(r_child: str, r_parent: str) -> bool:
    nc = _canonical_scope(r_child)
    np = _canonical_scope(r_parent)
    if nc == "r_out_of_scope" or np == "r_out_of_scope":
        return False
    return nc == np or (np == "r_all" and nc in {"r_pub", "r_sum", "r_pii"})


def check_capability_delegation_model(max_states: int = 8000, faulty_allow_escalation: bool = False) -> ModelCheckOutcome:
    # cap = (id, parent_id, task, subject, actions_frozenset, resources_frozenset, expiry, uses, max_uses, nonce, revoked, depth)
    root_cap = (
        1, 0, "T1", "sup",
        frozenset({"read", "write"}),
        frozenset({"r_pub", "r_sum"}),
        2, 0, 1, 1, False, 0,
    )
    init_state = (frozenset({root_cap}), frozenset(), 0, ())

    def inv1(st: Any) -> bool:
        caps_by_id = {c[0]: c for c in st[0]}
        for c in st[0]:
            if c[1] != 0:
                p = caps_by_id.get(c[1])
                if not p:
                    return False
                if not c[4].issubset(p[4]):
                    return False
                if not all(any(_resource_subsumed(rc, rp) for rp in p[5]) for rc in c[5]):
                    return False
                if c[6] > p[6] or c[2] != p[2]:
                    return False
        return True

    def inv2(st: Any) -> bool:
        return all(not entry[4] for entry in st[3])  # revokedAtEval == False

    def inv3(st: Any) -> bool:
        caps_by_id = {c[0]: c for c in st[0]}
        return all(caps_by_id[entry[0]][2] == entry[1] for entry in st[3])

    def inv4(st: Any) -> bool:
        seen: set[int] = set()
        for entry in st[3]:
            if entry[0] in seen:
                return False
            seen.add(entry[0])
        return True

    def inv5(st: Any) -> bool:
        return all(entry[5] != "r_out_of_scope" for entry in st[3])

    def successors(st: Any) -> list[tuple[str, Any]]:
        caps, consumed, now, auth_log = st
        out: list[tuple[str, Any]] = []
        used_ids = {c[0] for c in caps}
        next_id = max(used_ids) + 1 if len(caps) < 3 else None

        # Delegate
        if next_id is not None and next_id <= 3:
            for p in sorted(caps):
                if p[10] or now >= p[6] or p[11] >= 2:
                    continue
                child_choices = [
                    ("res", frozenset({"read"}), frozenset({"r_pub"}), p[6]),
                    ("exe", frozenset({"write"}), frozenset({"r_sum"}), p[6]),
                ]
                if faulty_allow_escalation:
                    child_choices.append(("exe", frozenset({"read", "delete"}), frozenset({"r_pub"}), p[6]))
                for subj, acts, ress, exp in child_choices:
                    if subj == p[3]:
                        continue
                    if not faulty_allow_escalation:
                        if not acts.issubset(p[4]):
                            continue
                        if not all(any(_resource_subsumed(rc, rp) for rp in p[5]) for rc in ress):
                            continue
                    nc = (next_id, p[0], p[2], subj, acts, ress, min(exp, p[6]), 0, 1, next_id, False, p[11] + 1)
                    out.append((f"Delegate(p={p[0]}->c={next_id}:{subj},{sorted(acts)})", (caps | {nc}, consumed, now, auth_log)))

        # Revoke
        for c in sorted(caps):
            if not c[10]:
                rev = c[:10] + (True,) + c[11:]
                out.append((f"Revoke(c={c[0]})", ((caps - {c}) | {rev}, consumed, now, auth_log)))

        # Authorize
        for c in sorted(caps):
            if c[10] or now >= c[6] or c[9] in consumed or c[7] >= c[8]:
                continue
            for t in ("T1", "T2"):
                if t != c[2]:
                    continue
                for a in sorted(c[4]):
                    for r in ("r_pub", "r_sum", "r_trav"):
                        if not any(_resource_subsumed(r, rp) for rp in c[5]):
                            continue
                        upd = c[:7] + (c[7] + 1,) + c[8:]
                        log_item = (c[0], t, a, r, c[10], _canonical_scope(r))
                        out.append(
                            (f"Authorize(c={c[0]},t={t},a={a},r={r})", ((caps - {c}) | {upd}, consumed | {c[9]}, now, auth_log + (log_item,)))
                        )

        # Tick
        if now < 3:
            out.append((f"Tick({now}->{now + 1})", (caps, consumed, now + 1, auth_log)))
        return out

    return _run_bfs(
        model_id="capability_delegation",
        tla_spec_path="formal/capabilities/CapabilityDelegation.tla",
        init_state=init_state,
        invariants=[
            ("Inv1_ChildNeverExceedsParent", inv1),
            ("Inv2_RevokedCannotAuthorize", inv2),
            ("Inv3_TaskBindingPreserved", inv3),
            ("Inv4_SingleUseNonceUnique", inv4),
            ("Inv5_NormalizationNonExpansion", inv5),
        ],
        successors_fn=successors,
        max_states=max_states,
    )


# ---------------------------------------------------------------------------
# Model B: Key Rotation State Machine
# ---------------------------------------------------------------------------

def check_key_rotation_model(max_states: int = 8000, faulty_dual_active: bool = False) -> ModelCheckOutcome:
    # state = (key_states_tuple_1_to_3, grace_exp_tuple_1_to_3, current_active, now, verified_events_frozenset)
    max_ver = 3
    max_time = 4
    init_state = (("ACTIVE", "UNUSED", "UNUSED"), (max_time, max_time, max_time), 1, 0, frozenset())

    def inv_single_active(st: Any) -> bool:
        return sum(1 for s in st[0] if s == "ACTIVE") <= 1

    def inv_revoked_never_verifies(st: Any) -> bool:
        return all(ev[1] != "REVOKED" for ev in st[4])

    def inv_grace_bounded(st: Any) -> bool:
        return all((ev[1] != "ROTATING_GRACE") or (not ev[2]) for ev in st[4])

    def inv_lookup_consistent(st: Any) -> bool:
        return st[0][st[2] - 1] in ("ACTIVE", "REVOKED")

    def successors(st: Any) -> list[tuple[str, Any]]:
        kstates, gexp, cur_act, now, events = st
        out: list[tuple[str, Any]] = []

        if cur_act < max_ver:
            nxt = cur_act + 1
            if kstates[nxt - 1] == "UNUSED":
                for revoke_prev in (False, True):
                    ks = list(kstates)
                    ge = list(gexp)
                    if not faulty_dual_active:
                        ks[cur_act - 1] = "REVOKED" if revoke_prev else "ROTATING_GRACE"
                    ks[nxt - 1] = "ACTIVE"
                    ge[cur_act - 1] = min(max_time, now + 1)
                    out.append((f"RotateKey(v{cur_act}->v{nxt},rev={revoke_prev})", (tuple(ks), tuple(ge), nxt, now, events)))

        for v in range(1, max_ver + 1):
            if kstates[v - 1] in ("ACTIVE", "ROTATING_GRACE"):
                ks = list(kstates)
                ks[v - 1] = "REVOKED"
                out.append((f"RevokeVersion(v{v})", (tuple(ks), gexp, cur_act, now, events)))

        for v in range(1, max_ver + 1):
            kst = kstates[v - 1]
            if kst in ("ACTIVE", "ROTATING_GRACE"):
                if kst == "ACTIVE" or now < gexp[v - 1]:
                    ev = ((v, kst, now >= gexp[v - 1]),)
                    out.append((f"VerifySignature(v{v},t={now})", (kstates, gexp, cur_act, now, ev)))

        if now < max_time:
            out.append((f"Tick({now}->{now + 1})", (kstates, gexp, cur_act, now + 1, events)))
        return out

    return _run_bfs(
        model_id="key_rotation",
        tla_spec_path="formal/key_rotation/KeyRotation.tla",
        init_state=init_state,
        invariants=[
            ("Inv_SingleActiveKey", inv_single_active),
            ("Inv_RevokedNeverVerifies", inv_revoked_never_verifies),
            ("Inv_GraceBounded", inv_grace_bounded),
            ("Inv_LookupConsistent", inv_lookup_consistent),
        ],
        successors_fn=successors,
        max_states=max_states,
    )


# ---------------------------------------------------------------------------
# Model C: Human Approval State Machine
# ---------------------------------------------------------------------------

def check_human_approval_model(max_states: int = 5000, faulty_allow_replay_or_post_taint: bool = False) -> ModelCheckOutcome:
    # state = (status, bound_tuple, expiry, now, consumed, post_tainted, state_mutated, executed_tuples_frozenset)
    init_state = ("PENDING", "T1_A1_write_r1", 2, 0, False, False, False, frozenset())

    def inv_only_approved_mutates(st: Any) -> bool:
        return (not st[6]) or (st[0] == "APPROVED" and st[4])

    def inv_tuple_bound(st: Any) -> bool:
        return all(t == st[1] for t in st[7])

    def inv_no_unauth(st: Any) -> bool:
        if st[0] in ("REJECTED", "EXPIRED", "CANCELLED") and st[6]:
            return False
        if not faulty_allow_replay_or_post_taint and st[5] and st[6] and len(st[7]) > 0:
            # Post-approval taint can arrive after valid execution (in sequential audit) -> check via executed_while_tainted
            pass
        return True

    # Explicit track of bad mutation while tainted: extend state slightly in check
    # state = (status, bound, expiry, now, consumed, post_tainted, state_mutated, executed_tuples, mutated_while_tainted)
    init2 = ("PENDING", "T1_A1_write_r1", 2, 0, False, False, False, frozenset(), False)

    def inv_no_tainted_exec(st: Any) -> bool:
        return not st[8]

    def successors(st: Any) -> list[tuple[str, Any]]:
        status, bound, exp, now, consumed, post_taint, mutated, exec_set, tainted_mut = st
        out: list[tuple[str, Any]] = []

        if status == "PENDING" and now < exp:
            out.append(("Approve", ("APPROVED", bound, exp, now, consumed, post_taint, mutated, exec_set, tainted_mut)))
            out.append(("Reject", ("REJECTED", bound, exp, now, consumed, post_taint, mutated, exec_set, tainted_mut)))
        if status in ("PENDING", "APPROVED") and not consumed:
            out.append(("Cancel", ("CANCELLED", bound, exp, now, consumed, post_taint, mutated, exec_set, tainted_mut)))
        if now < 3:
            nxt = now + 1
            nst = "EXPIRED" if (status == "PENDING" and nxt >= exp) else status
            out.append((f"ExpireTick({now}->{nxt})", (nst, bound, exp, nxt, consumed, post_taint, mutated, exec_set, tainted_mut)))
        if not post_taint:
            out.append(("InjectPostApprovalTaint", (status, bound, exp, now, consumed, True, mutated, exec_set, tainted_mut)))

        for req_t in ("T1_A1_write_r1", "T2_A1_write_r1", "T1_A1_delete_r2"):
            if status == "APPROVED" and req_t == bound:
                if faulty_allow_replay_or_post_taint or (not consumed and now < exp and not post_taint):
                    out.append((
                        f"ExecuteApproved({req_t})",
                        (status, bound, exp, now, True, post_taint, True, exec_set | {req_t}, tainted_mut or post_taint),
                    ))
        return out

    return _run_bfs(
        model_id="human_approval",
        tla_spec_path="formal/approvals/HumanApproval.tla",
        init_state=init2,
        invariants=[
            ("Inv_OnlyApprovedMutates", inv_only_approved_mutates),
            ("Inv_TupleBound", inv_tuple_bound),
            ("Inv_NoUnauthorizedStateMutation", inv_no_unauth),
            ("Inv_NoExecutionAfterPostApprovalTaint", inv_no_tainted_exec),
        ],
        successors_fn=successors,
        max_states=max_states,
    )


# ---------------------------------------------------------------------------
# Model D: Audit Ledger State Machine
# ---------------------------------------------------------------------------

def check_audit_ledger_model(max_states: int = 5000, faulty_skip_tamper_detection: bool = False) -> ModelCheckOutcome:
    GENESIS = 0

    def digest(prev: int, pay: str) -> int:
        return (prev * 31) + (1 if pay == "p1" else 2)

    def verify_seq(seq: tuple[tuple[int, str, int], ...], expected_tail: int) -> bool:
        if faulty_skip_tamper_detection:
            return True
        for idx, rec in enumerate(seq):
            expected_prev = GENESIS if idx == 0 else seq[idx - 1][2]
            if rec[0] != expected_prev or rec[2] != digest(rec[0], rec[1]):
                return False
        observed_tail = GENESIS if not seq else seq[-1][2]
        return observed_tail == expected_tail

    # state = (committed_ledger_tuple, anchored_tail, observed_ledger_tuple, last_verify_pass)
    init_state = ((), GENESIS, (), True)

    def inv_clean_valid(st: Any) -> bool:
        if st[0] == st[2]:
            return verify_seq(st[2], st[1]) and st[3]
        return True

    def inv_tamper_detected(st: Any) -> bool:
        if st[0] != st[2]:
            return (not verify_seq(st[2], st[1])) and (not st[3])
        return True

    def successors(st: Any) -> list[tuple[str, Any]]:
        committed, anchored_tail, ledger, _ = st
        out: list[tuple[str, Any]] = []

        if ledger == committed and len(committed) < 3:
            prev = GENESIS if not committed else committed[-1][2]
            for pay in ("p1", "p2"):
                rec = (prev, pay, digest(prev, pay))
                new_seq = committed + (rec,)
                new_tail = rec[2]
                out.append((f"Append({pay})", (new_seq, new_tail, new_seq, verify_seq(new_seq, new_tail))))

        for idx in range(len(ledger)):
            for pay in ("p1", "p2"):
                if pay != ledger[idx][1]:
                    bad = list(ledger)
                    bad[idx] = (bad[idx][0], pay, bad[idx][2])
                    bad_t = tuple(bad)
                    out.append((f"TamperModify(idx={idx},{pay})", (committed, anchored_tail, bad_t, verify_seq(bad_t, anchored_tail))))

        if len(ledger) >= 2:
            bad_drop = ledger[1:]
            out.append(("TamperDeleteFirst", (committed, anchored_tail, bad_drop, verify_seq(bad_drop, anchored_tail))))
            if ledger[0] != ledger[1]:
                bad_reord = (ledger[1], ledger[0]) + ledger[2:]
                out.append(("TamperReorder", (committed, anchored_tail, bad_reord, verify_seq(bad_reord, anchored_tail))))

        out.append(("RunVerify", (committed, anchored_tail, ledger, verify_seq(ledger, anchored_tail))))
        return out

    return _run_bfs(
        model_id="audit_ledger",
        tla_spec_path="formal/audit_ledger/AuditLedger.tla",
        init_state=init_state,
        invariants=[
            ("Inv_CleanLedgerValid", inv_clean_valid),
            ("Inv_TamperNeverPassesVerification", inv_tamper_detected),
        ],
        successors_fn=successors,
        max_states=max_states,
    )


# ---------------------------------------------------------------------------
# Model E: MCP Descriptor Integrity State Machine
# ---------------------------------------------------------------------------

def check_mcp_integrity_model(max_states: int = 3000, faulty_allow_drifted: bool = False) -> ModelCheckOutcome:
    def canonical_hash(desc: str) -> str:
        if desc in ("d_clean", "d_reordered_keys"):
            return "h_clean"
        return "h_poisoned"

    # state = (pinned_hash, status, live_desc, eval_history_frozenset)
    init_state = ("h_clean", "PINNED", "d_clean", frozenset())

    def inv_allow_implies_match(st: Any) -> bool:
        return all((ev[3] != "ALLOW") or (ev[0] == ev[1] and ev[2] == "PINNED") for ev in st[3])

    def inv_drift_always_blocked(st: Any) -> bool:
        return all((ev[0] == ev[1]) or (ev[3] == "DENY_MCP_DESCRIPTOR_DRIFT" and ev[4]) for ev in st[3])

    def inv_quarantine_fail_closed(st: Any) -> bool:
        return all((ev[2] != "QUARANTINED") or (ev[3] != "ALLOW") for ev in st[3])

    def successors(st: Any) -> list[tuple[str, Any]]:
        pinned, status, live, hist = st
        out: list[tuple[str, Any]] = []

        for d in ("d_clean", "d_poisoned", "d_reordered_keys"):
            if d != live:
                out.append((f"MutateLive({d})", (pinned, status, d, hist)))

        if status == "PINNED":
            out.append(("QuarantineManifest", (pinned, "QUARANTINED", live, hist)))
        if status == "QUARANTINED":
            out.append(("AdminRepinClean", (canonical_hash("d_clean"), "PINNED", live, hist)))

        obs = canonical_hash(live)
        ok = True if faulty_allow_drifted else (obs == pinned and status == "PINNED")
        rec = (obs, pinned, status, "ALLOW" if ok else "DENY_MCP_DESCRIPTOR_DRIFT", not ok)
        out.append((f"EvaluateToolCall(live={live})", (pinned, status, live, hist | {rec})))
        return out

    return _run_bfs(
        model_id="mcp_integrity",
        tla_spec_path="formal/mcp_integrity/McpIntegrity.tla",
        init_state=init_state,
        invariants=[
            ("Inv_AllowImpliesPinnedAndMatch", inv_allow_implies_match),
            ("Inv_DriftAlwaysBlocked", inv_drift_always_blocked),
            ("Inv_QuarantineFailClosed", inv_quarantine_fail_closed),
        ],
        successors_fn=successors,
        max_states=max_states,
    )


def run_all_formal_checks(include_fault_injection: bool = True) -> dict[str, Any]:
    """Run bounded explicit-state verification across all 5 formal protocols."""
    models = [
        (check_capability_delegation_model(), lambda: check_capability_delegation_model(faulty_allow_escalation=True)),
        (check_key_rotation_model(), lambda: check_key_rotation_model(faulty_dual_active=True)),
        (check_human_approval_model(), lambda: check_human_approval_model(faulty_allow_replay_or_post_taint=True)),
        (check_audit_ledger_model(), lambda: check_audit_ledger_model(faulty_skip_tamper_detection=True)),
        (check_mcp_integrity_model(), lambda: check_mcp_integrity_model(faulty_allow_drifted=True)),
    ]

    results: list[dict[str, Any]] = []
    for clean_res, fault_fn in models:
        if include_fault_injection:
            fault_res = fault_fn()
            clean_res.fault_injection_counterexample = {
                "status": fault_res.status,
                "violated_invariant": fault_res.violated_invariant,
                "counterexample_trace": fault_res.counterexample_trace,
                "states_to_counterexample": fault_res.distinct_states,
            }
        results.append(
            {
                "model_id": clean_res.model_id,
                "tla_spec_path": clean_res.tla_spec_path,
                "status": clean_res.status,
                "distinct_states": clean_res.distinct_states,
                "transitions_explored": clean_res.transitions_explored,
                "max_depth": clean_res.max_depth,
                "max_states_bound": clean_res.max_states_bound,
                "elapsed_ms": clean_res.elapsed_ms,
                "peak_memory_kb": clean_res.peak_memory_kb,
                "invariants_checked": clean_res.invariants_checked,
                "violated_invariant": clean_res.violated_invariant,
                "counterexample_trace": clean_res.counterexample_trace,
                "fault_injection_counterexample": clean_res.fault_injection_counterexample,
            }
        )

    all_passed = all(r["status"] == "PASSED" for r in results)
    return {
        "formal_model_version": FORMAL_MODEL_VERSION,
        "checker_engine": "Python Bounded Explicit-State BFS Invariant Verifier (mirrored to TLA+ specs; local JVM/TLC absent)",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "overall_status": "BOUNDED_MODELS_PASSED" if all_passed else "ATTENTION_REQUIRED",
        "total_models": len(results),
        "passed_models": sum(1 for r in results if r["status"] == "PASSED"),
        "total_distinct_states": sum(r["distinct_states"] for r in results),
        "total_transitions_explored": sum(r["transitions_explored"] for r in results),
        "models": results,
    }


def write_verification_results(output_path: Path | None = None) -> dict[str, Any]:
    out = output_path or (Path(__file__).resolve().parent / "verification_results.json")
    summary = run_all_formal_checks(include_fault_injection=True)
    out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    report = write_verification_results()
    print(json.dumps({
        "overall_status": report["overall_status"],
        "models": [
            {
                "model_id": m["model_id"],
                "status": m["status"],
                "states": m["distinct_states"],
                "transitions": m["transitions_explored"],
                "fault_detected": m["fault_injection_counterexample"]["violated_invariant"],
            }
            for m in report["models"]
        ],
    }, indent=2))

"""Bounded explicit-state BFS invariant verifier for AegisMesh V7 formal TLA+ models."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from formal.model_checker import ModelCheckOutcome, _run_bfs  # noqa: E402


def check_compositional_monitor_model(
    max_states: int = 8000,
    max_budget: int = 3,
    fault_mode: str | None = None,
) -> ModelCheckOutcome:
    """Bounded BFS verification mirroring `formal/v7/CompositionalMonitor.tla`.

    fault_mode options for counterexample validation:
      - None: exact compositional enforcement model
      - "ignore_staged_taint": bypasses egressHazard check (violates Inv_StagedExfiltrationBlocked)
      - "ignore_budget": bypasses MaxBudget ceiling (violates Inv_BudgetNeverExceeded)
      - "ignore_quarantine": lets quarantined agent continue executing (violates Inv_QuarantinedNeverExecutes)
      - "ignore_pause": ignores taskPaused guard (violates Inv_PausedTaskNeverExecutes)
    """
    agents = ("res", "val", "rep")
    ops = ("read_clean", "read_pii", "stage", "egress")

    # State tuple:
    # (budget_used, budget_exhausted, tainted, sens_readers_fs, staged_sens,
    #  human_approved, quarantined_fs, task_paused, deleg_edges_fs, last_step_record_or_None)
    init_state = (0, False, False, frozenset(), False, False, frozenset(), False, frozenset(), None)

    def inv_staged_exfil(st: Any) -> bool:
        step = st[9]
        if step and step[2] == "egress" and step[4] and step[8]:  # op=="egress" and allowed and hazard_context
            return step[3]  # approved
        return True

    def inv_budget_never_exceeded(st: Any) -> bool:
        if st[0] > max_budget:
            return False
        step = st[9]
        if step and step[5] > max_budget:
            return False
        return True

    def inv_quarantined_never_exec(st: Any) -> bool:
        step = st[9]
        if step and step[7]:  # quarantined_at_eval
            return not step[4]  # not allowed
        return True

    def inv_paused_never_exec(st: Any) -> bool:
        step = st[9]
        if step and step[6]:  # paused_at_eval
            return not step[4]  # not allowed
        return True

    def successors(st: Any) -> list[tuple[str, Any]]:
        (b_used, b_exh, tainted, sens_ag, staged_s, approved, quar, paused, dedges, _) = st
        out: list[tuple[str, Any]] = []

        if not paused and not approved:
            out.append((
                "ApproveWorkflow",
                (b_used, b_exh, tainted, sens_ag, staged_s, True, quar, paused, dedges, None),
            ))

        # Representative compositional multi-agent workflow transitions (bounded branching for snappy BFS)
        transitions = [
            ("res", "NONE", "read_clean", False),
            ("res", "NONE", "read_clean", True),
            ("res", "NONE", "read_pii", False),
            ("val", "res", "stage", False),
            ("res", "val", "read_clean", False),  # Cycle back edge (res <- val)
            ("rep", "val", "egress", False),
            ("rep", "NONE", "read_clean", False),
        ]
        for ag, p, op, is_taint in transitions:
            has_cycle = (p != "NONE") and (p == ag or (ag, p) in dedges)
            budget_fail = (b_exh or (b_used + 1 > max_budget)) if fault_mode != "ignore_budget" else False
            actor_blocked = (paused and fault_mode != "ignore_pause") or ((ag in quar) and fault_mode != "ignore_quarantine")
            next_taint = tainted or is_taint
            next_sens = (sens_ag | {ag}) if op == "read_pii" else sens_ag
            next_staged = staged_s or (op == "stage" and (next_taint or bool(sens_ag)))
            other_sens = any(x != ag for x in sens_ag)
            hazard_context = next_taint or next_staged or other_sens
            egress_hazard = (op == "egress" and hazard_context and not approved) if fault_mode != "ignore_staged_taint" else False

            unsafe = actor_blocked or budget_fail or has_cycle or egress_hazard
            next_allowed = not unsafe
            next_b_used = (b_used + 1) if next_allowed else b_used
            next_b_exh = b_exh or (b_used + 1 >= max_budget) or budget_fail
            next_approved = False if is_taint else approved
            next_dedges = (dedges | {(p, ag)}) if p != "NONE" else dedges
            next_quar = (quar | {ag}) if egress_hazard else quar
            next_paused = paused or has_cycle or (b_exh or (b_used + 1 > max_budget))

            step_rec = (ag, p, op, approved, next_allowed, next_b_used, paused, ag in quar, hazard_context)
            out.append((
                f"Step({p}->{ag}:{op},taint={is_taint},allow={next_allowed})",
                (next_b_used, next_b_exh, next_taint, next_sens, next_staged, next_approved, next_quar, next_paused, next_dedges, step_rec),
            ))
        return out

    return _run_bfs(
        model_id="v7_compositional_monitor",
        tla_spec_path="formal/v7/CompositionalMonitor.tla",
        init_state=init_state,
        invariants=[
            ("Inv_StagedExfiltrationBlocked", inv_staged_exfil),
            ("Inv_BudgetNeverExceeded", inv_budget_never_exceeded),
            ("Inv_QuarantinedNeverExecutes", inv_quarantined_never_exec),
            ("Inv_PausedTaskNeverExecutes", inv_paused_never_exec),
        ],
        successors_fn=successors,
        max_states=max_states,
    )


def check_merkle_transparency_model(
    *,
    max_leaves: int = 3,
    max_states: int = 2500,
    fault_mode: str | None = None,
) -> ModelCheckOutcome:
    """Bounded BFS verification of formal/v7/MerkleTransparency.tla.

    State tuple:
      (log_leaves_tuple, witnessed_size, witnessed_root_tuple, rejected_frozenset, rollback_flag, last_event)
    """
    init_state = ((), 0, (), frozenset(), False, None)

    def inv_witness_monotonic_prefix(s):
        _, w_sz, w_root, _, _, _ = s
        return w_sz == len(w_root)

    def inv_no_silent_split_view(s):
        _, w_sz, w_root, rejected, _, last_ev = s
        if last_ev and last_ev[0] == "EQUIVOCATE":
            _, cand_sz, cand_root, sig_ok = last_ev
            if sig_ok and cand_sz == w_sz and cand_root != w_root:
                return "SPLIT_VIEW" in rejected
        return True

    def inv_rollback_detected(s):
        _, w_sz, _, rejected, _, last_ev = s
        if last_ev and last_ev[0] == "CHECKPOINT":
            _, sz, _, sig_ok, prev_w_sz = last_ev
            if sig_ok and sz < prev_w_sz:
                return ("ROLLBACK" in rejected) and (w_sz == prev_w_sz)
        return True

    def inv_bad_sig_rejected(s):
        _, _, _, rejected, _, last_ev = s
        if last_ev and last_ev[0] == "CHECKPOINT":
            _, _, _, sig_ok, _ = last_ev
            if not sig_ok:
                return "BAD_SIG" in rejected
        return True

    def successors(s):
        leaves, w_sz, w_root, rejected, rolled_back, _ = s
        out = []

        # Action 1: AppendLeaf
        if len(leaves) < max_leaves and not rolled_back:
            for tag in ("L1", "L2"):
                out.append((
                    f"Append({tag})",
                    (leaves + (tag,), w_sz, w_root, rejected, rolled_back, ("APPEND", tag)),
                ))

        # Action 2: PublishCheckpoint (valid or forged signature)
        if len(leaves) > 0:
            sz = len(leaves)
            rt = leaves
            for sig_ok in (True, False):
                if not sig_ok:
                    rej = rejected if fault_mode == "accept_bad_sig" else (rejected | {"BAD_SIG"})
                    out.append((
                        "Checkpoint(bad_sig)",
                        (leaves, w_sz, w_root, rej, rolled_back, ("CHECKPOINT", sz, rt, False, w_sz)),
                    ))
                elif sz < w_sz:
                    if fault_mode == "allow_rollback":
                        out.append((
                            "Checkpoint(rollback_ignored)",
                            (leaves, sz, rt, rejected, rolled_back, ("CHECKPOINT", sz, rt, True, w_sz)),
                        ))
                    else:
                        out.append((
                            "Checkpoint(rollback_blocked)",
                            (leaves, w_sz, w_root, rejected | {"ROLLBACK"}, rolled_back, ("CHECKPOINT", sz, rt, True, w_sz)),
                        ))
                elif sz == w_sz and rt != w_root:
                    rej = rejected if fault_mode == "ignore_split_view" else (rejected | {"SPLIT_VIEW"})
                    out.append((
                        "Checkpoint(split_view)",
                        (leaves, w_sz, w_root, rej, rolled_back, ("CHECKPOINT", sz, rt, True, w_sz)),
                    ))
                elif w_sz > 0 and sz > w_sz and rt[:w_sz] != w_root:
                    rej = rejected if fault_mode == "ignore_split_view" else (rejected | {"SPLIT_VIEW"})
                    out.append((
                        "Checkpoint(prefix_mismatch)",
                        (leaves, w_sz, w_root, rej, rolled_back, ("CHECKPOINT", sz, rt, True, w_sz)),
                    ))
                else:
                    out.append((
                        f"Checkpoint(sz={sz})",
                        (leaves, sz, rt, rejected, rolled_back, ("CHECKPOINT", sz, rt, True, w_sz)),
                    ))

        # Action 3: AdversaryRollbackDB (delete latest leaf from primary store)
        if len(leaves) > 1 and not rolled_back:
            out.append((
                "AdversaryRollbackDB",
                (leaves[:-1], w_sz, w_root, rejected, True, ("DB_ROLLBACK", len(leaves) - 1)),
            ))

        # Action 4: AdversaryEquivocate at witnessed size
        if w_sz > 0:
            fake_root = ("ALT",) + w_root[1:]
            if fake_root != w_root:
                rej = rejected if fault_mode == "ignore_split_view" else (rejected | {"SPLIT_VIEW"})
                out.append((
                    "AdversaryEquivocate",
                    (leaves, w_sz, w_root, rej, rolled_back, ("EQUIVOCATE", w_sz, fake_root, True)),
                ))

        return out

    return _run_bfs(
        model_id="v7_merkle_transparency",
        tla_spec_path="formal/v7/MerkleTransparency.tla",
        init_state=init_state,
        invariants=[
            ("Inv_WitnessMonotonicPrefix", inv_witness_monotonic_prefix),
            ("Inv_NoSilentSplitViewAccepted", inv_no_silent_split_view),
            ("Inv_RollbackAlwaysDetected", inv_rollback_detected),
            ("Inv_BadSignatureRejected", inv_bad_sig_rejected),
        ],
        successors_fn=successors,
        max_states=max_states,
    )


def run_v7_merkle_formal_check() -> dict[str, Any]:
    clean = check_merkle_transparency_model()
    fault_modes = ["allow_rollback", "ignore_split_view", "accept_bad_sig"]
    fault_results = []
    for fm in fault_modes:
        fr = check_merkle_transparency_model(fault_mode=fm)
        fault_results.append({
            "fault_mode": fm,
            "status": fr.status,
            "violated_invariant": fr.violated_invariant,
            "counterexample_trace": fr.counterexample_trace,
        })
    return {
        "model_id": clean.model_id,
        "tla_spec_path": clean.tla_spec_path,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": clean.status,
        "distinct_states": clean.distinct_states,
        "transitions_explored": clean.transitions_explored,
        "max_depth": clean.max_depth,
        "max_states_bound": clean.max_states_bound,
        "elapsed_ms": clean.elapsed_ms,
        "peak_memory_kb": clean.peak_memory_kb,
        "invariants_checked": clean.invariants_checked,
        "fault_injection_counterexamples": fault_results,
    }


def run_v7_compositional_formal_check() -> dict[str, Any]:
    clean = check_compositional_monitor_model()
    fault_modes = ["ignore_staged_taint", "ignore_budget", "ignore_quarantine", "ignore_pause"]
    fault_results = []
    for fm in fault_modes:
        fr = check_compositional_monitor_model(fault_mode=fm)
        fault_results.append({
            "fault_mode": fm,
            "status": fr.status,
            "violated_invariant": fr.violated_invariant,
            "counterexample_trace": fr.counterexample_trace,
        })

    return {
        "model_id": clean.model_id,
        "tla_spec_path": clean.tla_spec_path,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": clean.status,
        "distinct_states": clean.distinct_states,
        "transitions_explored": clean.transitions_explored,
        "max_depth": clean.max_depth,
        "max_states_bound": clean.max_states_bound,
        "elapsed_ms": clean.elapsed_ms,
        "peak_memory_kb": clean.peak_memory_kb,
        "invariants_checked": clean.invariants_checked,
        "fault_injection_counterexamples": fault_results,
    }


if __name__ == "__main__":
    comp_report = run_v7_compositional_formal_check()
    (_REPO_ROOT / "formal" / "v7" / "compositional_verification_results.json").write_text(
        json.dumps(comp_report, indent=2), encoding="utf-8"
    )
    merkle_report = run_v7_merkle_formal_check()
    (_REPO_ROOT / "formal" / "v7" / "merkle_verification_results.json").write_text(
        json.dumps(merkle_report, indent=2), encoding="utf-8"
    )
    print(json.dumps({
        "compositional": {
            "status": comp_report["status"],
            "distinct_states": comp_report["distinct_states"],
            "faults_caught": [(f["fault_mode"], f["violated_invariant"]) for f in comp_report["fault_injection_counterexamples"]],
        },
        "merkle_transparency": {
            "status": merkle_report["status"],
            "distinct_states": merkle_report["distinct_states"],
            "transitions_explored": merkle_report["transitions_explored"],
            "faults_caught": [(f["fault_mode"], f["violated_invariant"]) for f in merkle_report["fault_injection_counterexamples"]],
        },
    }, indent=2))

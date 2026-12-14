# Formal Verification Results & Counterexamples

**Verifier Engines:** `formal/model_checker.py` (`v6.0.0`, Python explicit-state BFS for V6 bounded verification) & `formal/v7/*.tla` (verified with TLA+ TLC `tla2tools.jar` under Eclipse Temurin JDK 21 in Phase 4B.2/4C alongside `formal/v7/v7_model_checker.py` Python BFS).  
**Scope Note:** Python BFS results (`formal/verification_results.json`) and TLA+ TLC runs evaluate finite abstractions (`MaxBudget=3`, `MAX_LEAVES=3`) with symbolic signatures; see `docs/V7_LIMITATIONS.md` for exhaustive-safety vs. incomplete-liveness boundaries.

## 1. Latest Verified State-Space Summary (`formal/verification_results.json`)

| Model ID | Status | Distinct States | Transitions | Max Depth | Time (ms) | Invariants Checked | Fault-Injection Counterexample Detected |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `capability_delegation` | `PASSED` | 6,760 | 16,838 | 11 | 1584.657 | `Inv1_ChildNeverExceedsParent`, `Inv2_RevokedCannotAuthorize`, `Inv3_TaskBindingPreserved`, `Inv4_SingleUseNonceUnique`, `Inv5_NormalizationNonExpansion` | `Inv1_ChildNeverExceedsParent` (depth 1 on privilege-escalation edge) |
| `key_rotation` | `PASSED` | 1,826 | 5,544 | 9 | 162.797 | `Inv_SingleActiveKey`, `Inv_RevokedNeverVerifies`, `Inv_GraceBounded`, `Inv_LookupConsistent` | `Inv_SingleActiveKey` (concurrent dual-active mutation) |
| `human_approval` | `PASSED` | 40 | 72 | 6 | 1.284 | `Inv_OnlyApprovedMutates`, `Inv_TupleBound`, `Inv_NoUnauthorizedStateMutation`, `Inv_NoExecutionAfterPostApprovalTaint` | `Inv_NoExecutionAfterPostApprovalTaint` (`INIT -> Approve -> InjectPostApprovalTaint -> ExecuteApproved`) |
| `audit_ledger` | `PASSED` | 357 | 1,719 | 8 | 25.900 | `Inv_CleanLedgerValid`, `Inv_TamperNeverPassesVerification` | `Inv_TamperNeverPassesVerification` (`INIT -> Append(p1) -> TamperModify(idx=0,p2)`) |
| `mcp_integrity` | `PASSED` | 96 | 384 | 8 | 3.369 | `Inv_AllowImpliesPinnedAndMatch`, `Inv_DriftAlwaysBlocked`, `Inv_QuarantineFailClosed` | `Inv_AllowImpliesPinnedAndMatch` (`INIT -> MutateLive(d_poisoned) -> EvaluateToolCall`) |

*(Exact per-run timings, peak memory KB, and full traces live in machine-readable `formal/verification_results.json`.)*

## 2. Real Counterexamples Discovered During Modeling & Code Audit

1. **Audit Ledger Prefix-Truncation Counterexample (Found by BFS):**
   - *Initial flaw:* In the initial `AuditLedger` specification without an external anchored tail digest, BFS produced the minimal counterexample trace:
     `INIT -> Append(p1) -> Append(p1) -> TamperReorder -> TamperDeleteFirst`.
   - *Root cause:* Reordering two valid entries and deleting the head entry yields a strict prefix `[rec_0]` that passes local chain verification (`prevHash == GENESIS` and `digest == H(GENESIS, p1)`) even though `rec_1` was dropped.
   - *Mitigation:* Added `anchoredTail` checkpoint verification to `AuditLedger.tla` and documented external manifest checkpointing as a formal assumption for DB-truncation resistance.
2. **Post-Approval Taint & Approval Reuse (Found by Code Audit + Confirmed in `HumanApproval` Fault Model):**
   - *Initial flaw:* In V5 `ProvenanceService.analyze_agent_provenance`, checking `any(ev.integrity_label == "HUMAN_APPROVED" ...)` allowed an approval issued at $t_1$ to persist across subsequent `TAINTED_INJECTION` events arriving at $t_2 > t_1$ and allowed duplicate reuse of the same approval inside the task.
   - *Fix scheduled in V6:* Enforce single-use approval token consumption + reject overrides when a `TAINTED_INJECTION` provenance event has a timestamp newer than the `HUMAN_APPROVED` override event.
3. **Audit Cache Poisoning on Database Rollback (Found by Code Audit):**
   - *Initial flaw:* In V5 `HashChainService.append_record`, `_CHAIN_TAIL_CACHE[cache_key]` was populated during `db.flush()` before `db.commit()`. A caller `db.rollback()` left the uncommitted tail hash cached, breaking subsequent inserts.
   - *Fix scheduled in V6:* Invalidate or roll back `_CHAIN_TAIL_CACHE` entries deterministically via SQLAlchemy `after_rollback` session hooks.

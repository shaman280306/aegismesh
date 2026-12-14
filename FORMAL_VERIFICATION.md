# Formal Verification Specification & Findings (`FORMAL_VERIFICATION.md`)

## 1. Specified Protocols (`formal/`)
AegisMesh V6 formalizes five security-critical control-plane state machines in TLA+ alongside a bounded explicit-state BFS invariant checker (`formal/model_checker.py`):

1. **`CapabilityDelegation`** ([CapabilityDelegation.tla](formal/capabilities/CapabilityDelegation.tla)) — `6,760` distinct states, `16,838` transitions (`max_depth=11`, `1584.657 ms`). Checks child attenuation, revocation fail-closed, task binding, single-use nonce consumption, and URI normalization non-expansion (`5` invariants `PASSED`).
2. **`KeyRotation`** ([KeyRotation.tla](formal/key_rotation/KeyRotation.tla)) — `1,826` distinct states, `5,544` transitions (`max_depth=9`, `162.797 ms`). Checks single-active version discipline, immediate rejection of `REVOKED` versions, and bounded grace windows (`4` invariants `PASSED`).
3. **`HumanApproval`** ([HumanApproval.tla](formal/approvals/HumanApproval.tla)) — `40` distinct states, `72` transitions (`max_depth=6`, `1.284 ms`). Checks strict tuple binding, expiration, cancellation isolation, and post-approval taint rejection (`4` invariants `PASSED`).
4. **`AuditLedger`** ([AuditLedger.tla](formal/audit_ledger/AuditLedger.tla)) — `357` distinct states, `1,719` transitions (`max_depth=8`, `25.900 ms`). Checks genesis anchoring, chain continuity, and SQL modification/reorder/truncation detection against an external anchored tail checkpoint (`2` invariants `PASSED`).
5. **`McpIntegrity`** ([McpIntegrity.tla](formal/mcp_integrity/McpIntegrity.tla)) — `96` distinct states, `384` transitions (`max_depth=8`, `3.369 ms`). Checks canonical JSON key-order invariance, descriptor drift rejection (`-32003`), and quarantine enforcement (`3` invariants `PASSED`).

## 2. Counterexamples & Verification Engine Scope
- **V6 Protocols (`formal/model_checker.py`):** Verified via our deterministic Python explicit-state BFS verifier (`9,079` distinct states, `24,557` transitions across 5 bounded models) plus `5/5` fault-injection counterexamples.
- **V7 Protocols (`formal/v7/`, TLA+ TLC + Python BFS):**
  - `CompositionalMonitor.tla` (`MaxBudget=3`, `lastStep` abstraction): TLA+ TLC completed exhaustive bounded-parameter safety verification (`739,477,130` generated, `7,700,383` distinct, depth `13`, `0` remaining, exit `0`) over 5 state invariants (`TypeOK`, `Inv_StagedExfiltrationBlocked`, `Inv_BudgetNeverExceeded`, `Inv_QuarantinedNeverExecutes`, `Inv_PausedTaskNeverExecutes`), and detected `4/4` isolated fault injections (`exit 12`). A later fresh rerun hit computational bounds without completion claim.
  - `MerkleTransparency.tla` (`MAX_LEAVES=3`): TLA+ TLC completed exhaustive bounded verification (`11,464,491` generated, `3,501,631` distinct, depth `25`, `0` remaining, exit `0`) across `6` state invariants (`Safety`) and `3` action properties, and detected `3/3` isolated fault injections (`exit 12`). Temporal liveness remains incomplete under `MAX_LEAVES=3`.
  - Symbolic cryptographic signatures/roots remain abstract in TLA+ (do not verify Ed25519 or SHA-256 primitives).
- Modeling `AuditLedger` initially uncovered a **prefix-truncation counterexample** (`INIT -> Append(p1) -> Append(p1) -> TamperReorder -> TamperDeleteFirst`), proving that stateless chain checks without an external tail checkpoint cannot detect suffix truncation.
- Full assumptions, bounds, and unproven properties are recorded in `formal/MODEL_ASSUMPTIONS.md` and `docs/V7_LIMITATIONS.md`.

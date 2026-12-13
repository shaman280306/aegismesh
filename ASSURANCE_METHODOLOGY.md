# Assurance Methodology (`ASSURANCE_METHODOLOGY.md`)

AegisMesh V6 organizes security verification into five coupled assurance layers implemented under `backend/app/assurance/`:

1. **Formal Protocol Modeling (`formal/`):** Finite state-machine models capture protocol rules and fail-closed safety invariants independent of imperative code.
2. **Executable Property-Based & Stateful Testing (`backend/tests/property/`):** Hypothesis generators (`PROP-01`..`PROP-10`) verify invariant satisfaction across random inputs, thread races, rollbacks, and stateful KMS lifecycles with deterministic seeds (`derandomize=True`).
3. **Regression Preservation (`backend/tests/test_v6_regression_fixtures.py`):** Previously identified defects (`REG-01` post-approval taint, `REG-02` rollback cache poisoning, `REG-03` double-encoded/null-byte traversal) become permanent regression gates.
4. **Target-Adapter Conformance & Adversarial Evaluation (`conformance.py`, `scenarios.py`, `mutation.py`):** Evaluates 14 adversarial families (`ADV-01`..`ADV-14`), measures AST/source mutant kill rate across 8 concrete security mutations in isolated temp copies, and prevents missing artifacts from upgrading to `PASS`.
5. **Commit-Linked Manifest & Invalidation (`manifest.py`):** Computes aggregate SHA-256 digests over all security-critical Python and TLA+ files (`SECURITY_CRITICAL_PATHS`). Any unverified edit immediately marks status `STALE_INVALIDATED`.

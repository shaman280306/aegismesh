# AegisMesh V7 — Honest Scope Boundaries & Known Limitations

1. **Witness Trust-Domain Separation:**
   - `LocalDevWitnessAdapter` and `SeparateFileWitnessAdapter` (when stored on the same host filesystem as SQLite) do **not** provide independent protection against an adversary who compromises host root / OS administrator privileges (`trust_domain_independent = False`). True rollback/equivocation defense against host compromise requires running `RemoteWitnessClient` on an independently administered remote host.
2. **Finite Formal Verification Scope & Distinctions (TLC vs. Bounded BFS):**
   - **Actual TLA+ TLC runs (`formal/v7/`):**
     - `CompositionalMonitor.tla` (`MaxBudget=3`, `lastStep` abstraction): completed an exhaustive finite-state safety check over the configured bounds (`739,477,130` states generated, `7,700,383` distinct states, depth `13`, `0` remaining, exit code `0`, `5` safety invariants) in Phase 4B.2, plus `4/4` isolated fault-injection counterexamples (`exit code 12`). This abstraction preserves single-step safety properties; arbitrary cross-history properties and full temporal liveness are not verified. Note that a later uncached rerun hit local CPU/time limits before completion.
     - `MerkleTransparency.tla` (`MAX_LEAVES=3`): completed exhaustive finite-state checking (`11,464,491` states generated, `3,501,631` distinct states, depth `25`, `0` remaining, exit code `0`) across `6` state invariants and `3` action properties in Phase 4C, plus `3/3` isolated fault-injection counterexamples (`exit code 12`). Temporal liveness remains incomplete under finite `MAX_LEAVES=3`.
   - **Symbolic Crypto & Bounded Domains:** Formal TLA+ signatures, roots, and hashes are symbolic abstractions and do **not** constitute cryptographic proofs of Ed25519 or SHA-256 primitives, nor unbounded proofs over arbitrary agent counts, operation sets, or budget limits.
   - **Python Explicit-State BFS (`formal/model_checker.py`, `formal/v7/v7_model_checker.py`):** Provides fast deterministic CI sanity checking (including V6's 5 finite specs) and is explicitly distinct from TLA+ TLC verification.
3. **Policy Synthesis Generalization:**
   - Counterexample-guided policy synthesis derives least-privilege bounds from observed `PolicyDecision` history, `TemporalMonitorViolation` logs, and formal counterexamples. While strict non-weakening prevents relaxing existing security controls, unseen future legitimate workflows could trigger false blocks until reviewed or refined by a human operator.
4. **Synthetic Arena & Evaluation Data:**
   - All Arena and `v7_eval.py` experiments use reproducible synthetic multi-agent payloads and sandbox stores—never live external targets or real sensitive data. Observed 100% containment on these 8 attack classes does not imply zero residual risk against novel zero-day bypasses outside the tested threat model.
5. **Single-Worker SQLite Concurrency Envelope:**
   - Default local SQLite (`--workers 1`) uses an in-process runtime mutex around compositional step evaluation; high-throughput multi-worker production deployments should configure PostgreSQL (`postgresql+psycopg://`).

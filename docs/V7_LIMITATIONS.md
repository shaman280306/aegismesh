# AegisMesh V7 — Honest Scope Boundaries & Known Limitations

1. **Witness Trust-Domain Separation:**
   - `LocalDevWitnessAdapter` and `SeparateFileWitnessAdapter` (when stored on the same host filesystem as SQLite) do **not** provide independent protection against an adversary who compromises host root / OS administrator privileges (`trust_domain_independent = False`). True rollback/equivocation defense against host compromise requires running `RemoteWitnessClient` on an independently administered remote host.
2. **Bounded Formal Verification vs. Unbounded Proof:**
   - Because Java/TLC is absent on the local workstation and model checking bounds state parameters (`MAX_BUDGET=3`, `MAX_LEAVES=3`), `formal/v7/v7_model_checker.py` provides exhaustive verification within those finite bounds—not an unbounded theorem-proving guarantee over arbitrary infinite traces.
3. **Policy Synthesis Generalization:**
   - Counterexample-guided policy synthesis derives least-privilege bounds from observed `PolicyDecision` history, `TemporalMonitorViolation` logs, and formal counterexamples. While strict non-weakening prevents relaxing existing security controls, unseen future legitimate workflows could trigger false blocks until reviewed or refined by a human operator.
4. **Synthetic Arena & Evaluation Data:**
   - All Arena and `v7_eval.py` experiments use reproducible synthetic multi-agent payloads and sandbox stores—never live external targets or real sensitive data. Observed 100% containment on these 8 attack classes does not imply zero residual risk against novel zero-day bypasses outside the tested threat model.
5. **Single-Worker SQLite Concurrency Envelope:**
   - Default local SQLite (`--workers 1`) uses an in-process runtime mutex around compositional step evaluation; high-throughput multi-worker production deployments should configure PostgreSQL (`postgresql+psycopg://`).

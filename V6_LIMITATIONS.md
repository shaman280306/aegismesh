# V6 Limitations & Unverified Assumptions (`V6_LIMITATIONS.md`)

To preserve scientific and engineering integrity, the following limitations remain explicit in AegisMesh V6:

1. **Bounded Verification Is Not Unbounded Proof:** Finite explicit-state BFS (`MaxDepth=2..3`, up to `8,000` states per model) cannot rule out bugs at unbounded delegation depth or arbitrary token volumes.
2. **Absence of Local JVM/TLC:** The local Windows workstation lacks Java (`java: NOT FOUND`). While standard `.tla` and `.cfg` specifications are committed under `formal/`, execution locally uses our mirrored deterministic Python BFS checker (`formal/model_checker.py`).
3. **Self-Target Conformance Only:** `AegisMeshSelfTargetAdapter` tests AegisMesh against curated OWASP AISVS 1.0 criteria. Missing evidence or untested controls (`AISVS-C8.4` distributed consensus lock) remain strictly `NOT_TESTED` or `INCONCLUSIVE`; no external OWASP certification is claimed.
4. **Mutation Testing Scope (`87.5%` / `7/8`):** `MUT-01`..`MUT-08` inject targeted security bypasses rather than exhaustive whole-AST mutation across all Python modules. `MUT-08` (`1/8`) survives under single-process `_AUTHZ_LOCK` because `DeterministicPolicyEvaluator` checks `uses_count >= max_uses` prior to the SQL conditional update.
5. **SQLite Tail-Truncation & Single-Worker Assumptions:** Local SQLite development assumes `--workers 1` for in-process `threading.RLock()` guarantees and relies on external signed manifests (`assurance/latest_manifest.json`) to detect coordinated offline tail truncation.
6. **Liveness Untested Formally:** Temporal fairness/liveness under adversarial revocation or denial-of-service starvation is outside model scope (control plane prioritizes fail-closed safety).

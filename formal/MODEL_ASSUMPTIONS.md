# Formal Model Assumptions, Bounds & Unproven Properties

Each AegisMesh TLA+ specification models a finite abstraction of the runtime protocol under explicit environmental assumptions and bounds.

## 1. Environmental Assumptions

1. **Cryptographic Primitives:** Ed25519 signatures, AES-256-GCM authenticated encryption, HKDF-SHA256, and SHA-256 digests are modeled as idealized collision-free/unforgeable primitives (`Digest` uses an injective base-31 polynomial over small finite histories; real runtime uses SHA-256).
2. **Atomic Lock Serialization (`AuditLedger` & Nonce Store):** Concurrent HTTP/worker append operations acquire an in-process `threading.RLock()` (or database transaction boundary in multi-process Postgres deployments). Note that multi-worker deployment without DB-level row locks breaks this assumption unless PostgreSQL advisory/row locks are used.
3. **Trusted Clock Monotonicity:** Wall-clock time (`now`) is assumed to increase monotonically without backwards NTP jumps between issuance and evaluation.
4. **External Tail Anchor (`AuditLedger`):** A local database without an external checkpoint/manifest cannot detect coordinated DB-level **tail truncation** where the adversary deletes only the newest record while leaving the prefix hash-chain intact (discovered directly during V6 model checking — see `VERIFICATION_RESULTS.md`). Anchoring against signed Assurance Manifests or Compliance Evidence Packs closes this gap.
5. **MCP Server Descriptor Fidelity:** When an MCP client invokes `tools/call` without forwarding the server's live `live_descriptor`, the runtime verifies the pinned manifest status (`PINNED` vs `QUARANTINED`), whereas descriptor drift detection applies whenever `tools/list(verify_tools=...)` or `live_descriptor` is provided.

## 2. State-Space Bounds

- **Capability Delegation:** `MaxDepth = 2`, `MaxTime = 3`, max 3 capability instances per run, single-use `maxUses = 1`, finite action set `{"read", "write", "delete"}`, finite resource abstraction `{"r_pub", "r_sum", "r_pii", "r_trav"}`. Bounded explorer cap: `8,000` states.
- **Key Rotation:** `MaxVersion = 3`, `MaxTime = 4`, 1-tick bounded grace window. Bounded explorer cap: `8,000` states.
- **Human Approval:** Single approval item transitioning over `Tuples` (`3` tuples), `MaxTime = 3`, binary `postTainted` and `consumed` flags. Bounded explorer cap: `5,000` states.
- **Audit Ledger:** `MaxLen = 3` records over `{"p1", "p2"}`, up to one modification/head-delete/adjacent-swap per state. Bounded explorer cap: `5,000` states.
- **MCP Integrity:** `3` representative descriptors (`d_clean`, `d_poisoned`, `d_reordered_keys`), single tool manifest. Bounded explorer cap: `3,000` states.

## 3. Properties Modeled vs. Properties Remaining Unproven

- **Safety Properties Checked Within Bounds:** All named `Inv_*` invariants listed in `VERIFICATION_RESULTS.md` held across 100% of reachable states within the finite bounds above.
- **Liveness Properties:** Explicit temporal fairness / liveness formulas (`WF`/`SF` and `<>` progress properties under adversary starvation) are **not** proven; adversarial `Revoke`, `Quarantine`, or infinite `Tick` traces intentionally allow fail-closed termination rather than guaranteed eventual execution.
- **Unproven Outside Model Scope:**
  - Arbitrary delegation DAG depth $> 2$ or unbounded multi-org key rotation histories ($>3$ versions).
  - Cross-process race conditions across multiple Uvicorn workers on SQLite (V6 mandates `--workers 1` for SQLite; PostgreSQL row locking is outside the SQLite single-process model).
  - Unbounded JSON payload parser equivalence between Python `json.loads` and external LLM/MCP client JSON parsers.

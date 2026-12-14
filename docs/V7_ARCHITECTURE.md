# AegisMesh V7 — Architecture Overview

**Tagline:** *Every Agent. Every Delegation. Every Action. Verified.*  
**Research Foundation:** *Effect-Centric Delegation Assurance for Secure Multi-Agent AI Workflows*

## Architectural Layers (V1–V7 Cumulative Stack)

AegisMesh V7 extends the V1–V6 DEAG control plane and formal assurance layer additively without replacing any existing security boundary:

1. **V1–V5 Identity, Capability, Policy & Effect Core:**
   - Ed25519 identity + AES-256-GCM envelope KMS with key rotation (`ACTIVE -> ROTATING_GRACE -> REVOKED`)
   - 5-invariant DEAG capability attenuation & traversal-hardened URI normalization
   - Fail-closed deterministic Policy Engine + SHA-256 Effect Recorder & hash-chained audit ledger
   - MCP JSON-RPC 2.0 descriptor drift pinning, HITL signed overrides, Secure RAG firewall, A2A mutual auth, Time-Travel What-If Replay
2. **V6 Formal Assurance & Conformance:**
   - 5 TLA+ specifications (`formal/`), Hypothesis property tests, OWASP AISVS 1.0 self-assessment adapter, AST mutation testing, commit-linked assurance manifest
3. **V7 Compositional Security Engine (`backend/app/compositional/`):**
   - Canonical compositional event schema (`compositional_events`), finite-trace LTL temporal monitor (`temporal_monitor_rules`, `temporal_monitor_violations`), cross-agent causal trace reconstruction, atomic shared workflow budgets (`workflow_budget_policies`, `budget_consumption_records`), and deterministic containment (`QUARANTINE_AGENT`, `PAUSE_TASK`, `DENY`).
   - Bounded model checking via `formal/v7/CompositionalMonitor.tla`.
4. **V7 Merkle Transparency & External Witness Layer (`backend/app/transparency/`):**
   - RFC 6962-inspired domain-separated SHA-256 Merkle tree (`merkle_log_entries`), dedicated Ed25519 Signed Tree Heads (`transparency_checkpoints`), inclusion/consistency proofs, and pluggable witnesses (`witness_records`) detecting rollback, truncation, stale STHs, and split-view equivocation.
   - Bounded model checking via `formal/v7/MerkleTransparency.tla`.
5. **V7 Counterexample-Guided Least-Privilege Policy Synthesis (`backend/app/policy_synthesis/`):**
   - Synthesizes strictly non-weakening least-privilege policies (`policy_synthesis_runs`, `policy_candidates`, `policy_candidate_evidence`) gated on explicit human operator approval and version rollback.
6. **V7 Real MCP Interop & Red-Team/Blue-Team Arena (`integrations/mcp/stdio_server.py`, `backend/app/mcp/transport.py`, `backend/app/arena/`):**
   - Live newline-delimited `stdio` MCP subprocess server and Streamable HTTP/SSE transport (`POST /api/v1/mcp/streamable`) with request-correlation replay protection (`-32005`), timeout guards (`-32006`), and SHA-256 descriptor pinning (`-32003`).
   - 8 synthetic reproducible Red/Blue attack-defense scenarios (`arena_scenarios`, `arena_execution_runs`).
7. **V7 Bright-First Spatial 3D Console (`frontend/`):**
   - Pearl-White / Ice-Blue / Electric-Blue / Cyan / Indigo bright-first default theme with secondary Dark mode toggle, lazy-loaded Three.js spatial visualizations with accessible 2D fallbacks and `prefers-reduced-motion` support, and dedicated V7 pages (`/compositional`, `/transparency`, `/policy-synthesis`, `/arena`).

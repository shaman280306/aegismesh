# Changelog

## 0.7.0 (V7 — Compositional Security, Merkle Transparency, Policy Synthesis, Real MCP Interop & Spatial UI)
- **Compositional Security Engine & Formal TLA+ Model (`M1–M2`):** Added `backend/app/compositional/` (canonical compositional event stream, finite-trace LTL monitor covering staged exfiltration / revocation / approval-binding / cascading bursts, atomic `WorkflowBudgetEngine`, causal trace builder, `QUARANTINE_AGENT` & `PAUSE_TASK` containment) + `formal/v7/CompositionalMonitor.tla` (`1,865` states, `4/4` fault counterexamples).
- **Merkle Transparency & External Witness Verification (`M3–M4`):** Added `backend/app/transparency/` (RFC 6962 domain-separated `0x00`/`0x01` SHA-256 Merkle tree, inclusion & consistency proofs, dedicated Ed25519 STH keystore, `LocalDevWitnessAdapter`, `SeparateFileWitnessAdapter`, `RemoteWitnessClient` interface, gossip split-view & rollback/truncation detection) + `formal/v7/MerkleTransparency.tla` (`763` states, `3/3` faults caught).
- **Counterexample-Guided Least-Privilege Policy Synthesis (`M5`):** Added `backend/app/policy_synthesis/` synthesizing non-weakening least-privilege rules over historical ALLOW/DENY traces & formal counterexamples with mandatory human operator approval and version rollback.
- **Real MCP Interop & Controlled Red/Blue Arena (`M6`):** Added genuine newline-delimited `stdio` MCP subprocess server (`integrations/mcp/stdio_server.py`), Streamable HTTP/SSE endpoint (`/api/v1/mcp/streamable`) with correlation replay (`-32005`) and timeout (`-32006`) guards, and 8 synthetic Red-Team/Blue-Team Arena scenarios (`backend/app/arena/`, `/api/v1/arena/*`).
- **Bright-First Spatial 3D Console (`M7`):** Added pearl-white/ice-blue/electric-blue/cyan/indigo default palette with optional dark-mode toggle, lazy-loaded Three.js `SpatialAgentNetwork3D` & `MerkleTree3D` with 2D fallbacks & reduced-motion support, and 4 new V7 routes (`/compositional`, `/transparency`, `/policy-synthesis`, `/arena`; `32/32` routes built).
- **Reproducible Research Evaluation & Docs (`M8`):** Added `research/v7_eval.py` (JSON/CSV/LaTeX outputs), 8 V7 architecture/protocol/methodology/limitations docs under `docs/`, and verified `81/81` pytest + isolated Alembic `base->head->base->head` (`c081cbac5730`).

## 0.6.0 (V6 — Formal Assurance, Property Testing, Conformance Engine & Mutation Evaluation)
- **Formal Security Specifications (`formal/`):** Authored TLA+ specifications + `.cfg` configs and bounded explicit-state BFS verifier (`formal/model_checker.py`) for `CapabilityDelegation`, `KeyRotation`, `HumanApproval`, `AuditLedger`, and `McpIntegrity`. Discovered and fixed `AuditLedger` external tail-checkpoint need and `HumanApproval` post-approval taint invalidation.
- **Security Hardening & Regression Fixes:** Fixed `HashChainService` rollback tail-cache poisoning (`after_rollback`) and raw SQL stale ORM identity-map reads (`populate_existing()`), strengthened double-encoded & null-byte URI traversal blocking, enforced atomic concurrent nonce updates, and removed hardcoded `"ATTESTED"` defaults in `compliance.py`.
- **Property-Based Verification (`backend/tests/property/`):** Added `hypothesis` deterministic checks (`PROP-01`..`PROP-10`) including stateful `RuleBasedStateMachine` KMS lifecycle testing and `REG-01`..`REG-03` regression fixtures.
- **Independent Conformance & Mutation Engine (`backend/app/assurance/`):** Built `SecurityTargetAdapter`, curated OWASP AISVS 1.0 mapping (`PASS`/`FAIL`/`NOT_TESTED`/`NOT_APPLICABLE`/`INCONCLUSIVE`), 14-family adversarial suite (`ADV-01`..`ADV-14`), isolated 8-mutant source mutation runner (`7/8` killed = `87.5%`), commit-linked manifest invalidation, CI gates, V6 research evaluation (`research/v6_assurance_eval.py`), and Next.js routes (`/assurance`, `/formal`, `/conformance`, `/regressions`, `/research`).

## 0.5.0 (V5 — Cryptographic KMS, Forensic Replay, Adversarial Fuzzer, OTel & Compliance)
- **AES-256-GCM Envelope KMS & Automated Key Rotation:** Added `backend/app/core/kms.py` (HKDF-SHA256 + AES-256-GCM), `agent_key_versions` table (`ACTIVE`, `ROTATING_GRACE`, `REVOKED`), `POST /api/v1/agents/{agent_id}/rotate-key`, and `keys/{version}/revoke`.
- **Time-Travel Forensic Replay & Counterfactual What-If Simulator:** Added `backend/app/forensics/service.py`, `/api/v1/forensics/tasks/{task_id}/timeline` & `/replay-what-if`, and `/forensics` step scrubber UI.
- **Adversarial Fuzzing Suite & URI Traversal Hardening:** Added `simulator/fuzzer/adversarial_fuzzer.py` (120-case 6-class seeded fuzzer), `POST /api/v1/experiments/run-fuzz-suite`, and `posixpath.normpath` + zero-width/NFKC `DENY_PATH_TRAVERSAL` enforcement.
- **OpenTelemetry Spans, Prometheus `/metrics` & Compliance Evidence Packs:** Added `backend/app/core/telemetry.py`, `GET /api/v1/metrics`, `/metrics/telemetry`, `GET /api/v1/compliance/evidence-pack` (OWASP/NIST/SOC2 signed bundle), and `/compliance` UI.
- **Concurrency Stress & Hash-Chain Serialization:** Added `simulator/runner/load_benchmark.py` (`500` sequential & burst operations) and thread-safe tail-cache serialization in `HashChainService`.

## 0.4.0 (V4 — Enterprise Auth & API Vault, Secure RAG Firewall, A2A Mutual-Auth Bus & Live SSE SOC)
- Enterprise `/login`, `am_live_` scoped Service API Keys, Secure RAG Firewall (`/knowledge`), A2A Mutual-Auth & ASI05 Memory Guard (`/mesh`), Live SSE SOC `/dashboard`, and 40-case AgentDojo/InjecAgent suite.

## 0.3.0 (V3 — Production Deployment, Live LLM Adapter & Paper Artifacts)
- PostgreSQL/Neon URL normalization, `render.yaml`, `frontend/vercel.json`, OpenAI/Groq/Ollama live agent adapter, and `research/generate_paper_artifacts.py`.

## 0.2.0 (V2 — MNC-Grade Architectural Hardening)
- Obsidian/Tungsten/Amber-Gold UI, `Ctrl+K` Command Palette, `ProofInspectorDrawer`, MCP JSON-RPC 2.0 Security Proxy, HITL Approvals, 250-trial ablations, and JWT RBAC + Rate Limiting.

## 0.1.0 — Initial Release (V1)
- Modular monolith FastAPI Control Plane, Ed25519 delegation attenuation, DEAG provenance, append-only SHA-256 ledger, 4-agent simulator, ML anomaly detection, and Next.js console.

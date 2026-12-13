# Changelog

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

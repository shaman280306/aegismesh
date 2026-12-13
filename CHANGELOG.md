# Changelog

## 0.4.0 (V4 — Enterprise Auth & API Vault, Secure RAG Firewall, A2A Mutual-Auth Bus & Live SSE SOC)
- **Enterprise Auth Portal & Scoped API Key Vault:** Added `/login` authentication portal, `service_api_keys` table (`am_live_` prefix + SHA-256 hash), granular scope enforcement (`require_scope`), `X-Aegis-API-Key` support in `AegisMeshClient` and `AegisMeshLangGraphGuard`, and vault management in `/settings`.
- **Secure RAG & Knowledge Provenance Firewall:** Added `knowledge_documents` & `knowledge_chunks`, CPU-native `scikit-learn` TF-IDF retrieval (`backend/app/rag/`), trust tiers (`VERIFIED_INTERNAL`, `EXTERNAL_UNVERIFIED`, `POISON_QUARANTINED`), automatic DEAG taint emission, and `/knowledge` UI.
- **A2A Mutual-Auth Bus & Shared Memory Guard:** Added `a2a_messages` & `shared_memory_entries`, Ed25519 signed envelopes with monotonic `seq_num` replay protection, OWASP ASI05 tainted shared-memory write blocking (`DENY_TAINTED_MEMORY_WRITE`), and `/mesh` UI.
- **Live SSE SOC Command Center & OWASP Matrix:** Added `GET /api/v1/stream/events` (`text/event-stream`) and `/posture` (`ASI01`–`ASI06`), live SSE ticker and agent quarantine/restore controls on `/dashboard` and `/agents`.
- **External Benchmark Corpus Adapter:** Added curated 40-case AgentDojo/InjecAgent corpus (`research/datasets/agentdojo_injecagent_sample.json`), `simulator/adapters/external_benchmarks.py`, and `POST /api/v1/experiments/run-external-suite`.

## 0.3.0 (V3 — Production Deployment, Live LLM Adapter & Paper Artifacts)
- **Cloud PostgreSQL + Render + Vercel Readiness:** Added `normalize_database_url` (`postgres://` / `postgresql://` -> `postgresql+psycopg://` preserving Neon `sslmode=require`), idempotent startup Alembic upgrade + demo workspace auto-seed, `CORS_ORIGIN_REGEX` (`https://*.vercel.app`) + `FRONTEND_URL`, `render.yaml`, `frontend/vercel.json`, and `psycopg[binary]`.
- **OpenAI-Compatible & Groq/Ollama Live Agent Adapter:** Added `integrations/llm_agent/runner.py` (`LiveMultiAgentRunner`) and `POST /api/v1/lab/run-live-agent`.
- **Reproducible Paper & Patent Artifact CLI:** Added `research/generate_paper_artifacts.py --trials 250 --seed 42`.

## 0.2.0 (V2 — MNC-Grade Architectural Hardening)
- **Obsidian, Tungsten & Amber-Gold UI Overhaul:** `#070709` / `#0E0F13` / `#F59E0B` palette, `Ctrl+K` Command Palette, `ProofInspectorDrawer`.
- **MCP JSON-RPC 2.0 Security Proxy & Rug-Pull Defense:** `mcp_tool_manifests`, `/api/v1/mcp/rpc`, `/mcp` UI.
- **HITL Approval & Signed Override Workflow:** `approval_requests`, `/api/v1/approvals`, `/approvals` UI.
- **250-Trial Statistical Benchmark & Ablation Engine:** 8 modes, 95% CI, P50/P95/P99, CSV/LaTeX exports.
- **JWT Authentication, RBAC & Rate Limiting:** `/register`, `/login`, `/demo-session`, `TokenBucketRateLimiter`.

## 0.1.0 — Initial Release (V1)
- Modular monolith FastAPI Control Plane, Ed25519 delegation attenuation, DEAG provenance, append-only SHA-256 ledger, 4-agent simulator, ML anomaly detection, and Next.js console.

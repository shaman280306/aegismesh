# AegisMesh Control Plane REST API (`/api/v1`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Service health, DB connectivity, active policy version, audit chain status |
| `POST` | `/api/v1/auth/bootstrap` & `/demo-session` | Initialize demo organization/user and issue JWT |
| `POST` | `/api/v1/auth/register` & `/login` | Register RBAC user (`OWNER`/`ADMIN`/`RESEARCHER`/`VIEWER`) or sign in |
| `GET` | `/api/v1/auth/me` | Inspect current JWT or `X-Aegis-API-Key` actor |
| `POST` / `GET` | `/api/v1/auth/api-keys` & `/{key_id}/revoke` | Mint (`am_live_...`), list, and revoke scoped Service API Keys |
| `POST` / `GET` | `/api/v1/agents` & `/{agent_id}` | Register Ed25519 agents, list inventory, inspect capabilities |
| `POST` | `/api/v1/agents/{agent_id}/revoke` \| `/quarantine` \| `/restore` | Containment revocation, quarantine, and restoration controls |
| `POST` / `GET` | `/api/v1/tasks` & `/{task_id}` | Create principal-owned tasks and inspect status |
| `POST` / `GET` | `/api/v1/delegations` | Issue attenuated Ed25519 delegations and audit rejected escalations |
| `POST` / `GET` | `/api/v1/authorize` & `/decisions` | Evaluate deterministic PolicyEngine rules and query decision log |
| `POST` / `GET` | `/api/v1/executions` & `/effects` | Guarded tool execution with before/after SHA-256 state proofs |
| `POST` / `GET` | `/api/v1/provenance` & `/{task_id}` | Append DEAG edges and retrieve React Flow graph |
| `GET` | `/api/v1/audit` & `/verify-integrity` | Query append-only ledger and recompute SHA-256 chain integrity |
| `POST` / `GET` | `/api/v1/policies`, `/{id}/activate`, `/simulate` | Manage policy versions and run dry-run simulations |
| `GET` / `PATCH` | `/api/v1/alerts` & `/{alert_id}` | View and triage security alerts |
| `POST` / `GET` | `/api/v1/approvals` & `/{id}/resolve` | List HITL queue and resolve with signed `HUMAN_APPROVED` override |
| `POST` / `GET` | `/api/v1/mcp/manifests`, `/rpc`, `/simulate-rug-pull` | MCP JSON-RPC 2.0 proxy and SHA-256 descriptor pinning |
| `POST` / `GET` | `/api/v1/rag/documents`, `/{id}/quarantine`, `/query` | Secure RAG ingestion, quarantine, and taint-emitting TF-IDF query |
| `GET` / `POST` | `/api/v1/a2a/cards`, `/send`, `/messages`, `/memory` | Mutual-auth Ed25519 A2A bus and shared workflow memory guard |
| `GET` | `/api/v1/stream/events` & `/posture` | Live SSE event stream (`text/event-stream`) and OWASP `ASI01`–`ASI06` matrix |
| `POST` | `/api/v1/lab/run-live-agent` | Execute live Groq/OpenAI/Ollama/fallback LLM workflow through AegisMesh |
| `POST` / `GET` | `/api/v1/experiments`, `/run-external-suite`, `/export-suite` | 250-trial ablation benchmarks, AgentDojo/InjecAgent 40-case suite, CSV/LaTeX exports |
| `POST` / `GET` | `/api/v1/analytics/train-baseline` & `/anomalies` | Train CPU Isolation Forest / Random Forest anomaly scorers |

# AegisMesh

**Every Agent. Every Delegation. Every Action. Verified.**  
*Effect-Centric Delegation Assurance for Secure Multi-Agent AI Workflows*

AegisMesh is an open-source multi-agent AI security control plane, MCP gateway, Secure RAG firewall, A2A mutual-auth bus, and empirical cybersecurity research workbench.

---

## System Architecture (DEAG Control Plane & Zero-Trust Gateways)

```mermaid
flowchart LR
  U["Principal / HITL Operator"] -->|JWT / RBAC / am_live_ API Key| CP["AegisMesh Control Plane"]
  CP -->|OWNS_TASK| S["Supervisor Agent (Ed25519)"]
  S -->|DELEGATES_TO (C_child <= C_parent)| R["Researcher Agent"]
  R <-->|Signed A2A + Seq Guard| V["Validator Agent"]
  V -->|RECOMMENDATION| E["Executor Agent"]
  R -->|TF-IDF Query + Trust Tier| RAG["Secure RAG Provenance Firewall"]
  E -->|MCP JSON-RPC 2.0 / Tool Call| PE["Deterministic Policy Engine + MCP Guard"]
  PE -->|ALLOW| EX["Guarded Tool & Shared Memory Execution"]
  PE -->|REQUIRE_APPROVAL| HITL["HITL Approval Queue (Signed Override)"]
  PE -->|DENY| BLK["Blocked (Zero Resource Mutation)"]
  EX -->|SHA-256 before/after| EFF["Append-Only Hash-Chained Ledger + SSE Stream"]
```

### Enterprise Security Capabilities (V1–V4)
1. **Enterprise Auth Portal & Scoped API Key Vault (`/login`, `/settings`):** HS256 JWT authentication with RBAC (`OWNER`, `ADMIN`, `RESEARCHER`, `VIEWER`), plus SHA-256 hashed `am_live_` Service API Keys with granular scopes (`agents:write`, `authorize:eval`, `mcp:rpc`, `rag:query`, `experiments:run`, `a2a:send`, `memory:write`).
2. **Ed25519 Cryptographic Capability Attenuation:** Every delegation edge enforces task binding, action subset (`C_child <= C_parent`), resource sub-scope without traversal, expiry, and persistent `consumed_nonces` replay protection.
3. **Secure RAG Provenance Firewall (`/knowledge`):** CPU-native `scikit-learn` TF-IDF retrieval over chunked, SHA-256 hashed documents (`VERIFIED_INTERNAL`, `EXTERNAL_UNVERIFIED`, `POISON_QUARANTINED`) that emits DEAG provenance taint edges automatically on query.
4. **A2A Mutual-Auth Message Bus & Memory Guard (`/mesh`):** Ed25519 signed inter-agent envelopes with strictly increasing `seq_num` replay defense and OWASP ASI05 shared-memory poisoning blocks (`DENY_TAINTED_MEMORY_WRITE`).
5. **MCP JSON-RPC 2.0 Security Proxy (`/mcp`):** Pins canonical SHA-256 tool manifests and rejects descriptor drift (`-32003` / `DENY_MCP_DESCRIPTOR_DRIFT`).
6. **Human-in-the-Loop (HITL) Approval Queue (`/approvals`):** Holds `REQUIRE_APPROVAL` operations with zero mutation until an authorized operator submits a signed `HUMAN_APPROVED` override.
7. **Real-Time SSE SOC Command & OWASP Posture (`/dashboard`):** Streams live telemetry over `GET /api/v1/stream/events` with live OWASP Agentic Top 10 (`ASI01`–`ASI06`) posture tracking and one-click agent quarantine/restore.
8. **Statistical Ablation & External Corpus Benchmarks (`/experiments`):** Runs 250-trial 8-mode ablation suites (with 95% CIs, P50/P95/P99, CSV/LaTeX exports) plus the 40-case curated AgentDojo/InjecAgent suite.

---

## Local Quickstart (CPU-First / SQLite Default)

```powershell
# Terminal 1: Backend Control Plane
cd backend
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --workers 1

# Terminal 2: Frontend Console
cd frontend
$env:NEXT_TELEMETRY_DISABLED="1"
npm run dev
```

Open `http://localhost:3000`:
- Press `Ctrl+K` for the Command Palette.
- Visit `/login` for JWT role login or one-click Demo Researcher access.
- Visit `/dashboard` for live SSE telemetry and OWASP `ASI01`–`ASI06` posture.
- Visit `/knowledge` for the Secure RAG Firewall and `/mesh` for A2A Mutual-Auth & Shared Memory Guard.

---

## Reproducible Paper Artifacts & Tests
```powershell
# Generate 250-trial JSON, IEEE booktabs LaTeX, and Markdown summary
python research/generate_paper_artifacts.py --trials 250 --seed 42

# Run complete backend test suite
cd backend && .\.venv\Scripts\pytest.exe -v

# Typecheck & build frontend
cd frontend && npx tsc --noEmit && npm run build
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for Render + Neon PostgreSQL + Vercel deployment.

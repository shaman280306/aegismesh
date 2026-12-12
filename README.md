# AegisMesh

**Every Agent. Every Delegation. Every Action. Verified.**  
*Effect-Centric Delegation Assurance for Secure Multi-Agent AI Workflows*

AegisMesh is an open-source multi-agent AI security control plane, MCP gateway, and empirical cybersecurity research workbench. It enforces deterministic, fail-closed authorization across autonomous multi-agent delegation chains by combining cryptographic capability attenuation, cross-agent provenance taint tracking, MCP descriptor pinning, human-in-the-loop (HITL) overrides, and before/after SHA-256 effect verification.

---

## System Architecture (DEAG Control Plane)

```mermaid
flowchart LR
  U["Principal User / HITL Operator"] -->|OWNS_TASK| S["Supervisor Agent (Ed25519)"]
  S -->|DELEGATES_TO (C_child <= C_parent)| R["Researcher Agent"]
  R -->|TRANSFERS_DATA (UNTRUSTED / TAINTED)| V["Validator Agent"]
  V -->|RECOMMENDATION| E["Executor Agent"]
  E -->|MCP JSON-RPC 2.0 / Tool Call| PE["Deterministic Policy Engine + MCP Descriptor Guard"]
  PE -->|ALLOW| EX["Guarded Sandbox / Tool Execution"]
  PE -->|REQUIRE_APPROVAL| HITL["HITL Approval Queue (Signed Override)"]
  PE -->|DENY| BLK["Blocked (Zero Resource Mutation)"]
  EX -->|SHA-256 before/after| EFF["Append-Only Hash-Chained Audit & Effect Ledger"]
  EFF -.->|Advisory Telemetry Only| ML["CPU Isolation Forest & Random Forest"]
```

### Core Security Capabilities
1. **Ed25519 Cryptographic Capability Attenuation:** Every delegation edge issues an Ed25519-signed token enforcing task binding, action subset (`C_child <= C_parent`), resource sub-scope without traversal, expiry, and persistent `consumed_nonces` replay protection.
2. **Cross-Agent Provenance Taint Tracking:** Tracks `TRUSTED_PRINCIPAL`, `VERIFIED_INTERNAL`, `UNTRUSTED_EXTERNAL`, `TAINTED_INJECTION`, and `HUMAN_APPROVED` across multi-agent hops, deterministically blocking downstream tainted mutations.
3. **MCP JSON-RPC 2.0 Security Proxy & Rug-Pull Defense:** Pins canonical SHA-256 tool manifests (`mcp_tool_manifests`) and rejects descriptor drift with JSON-RPC `-32003` (`DENY_MCP_DESCRIPTOR_DRIFT`).
4. **Human-in-the-Loop (HITL) Approval Queue:** Holds `REQUIRE_APPROVAL` actions with zero resource mutation until an authorized operator submits a signed `HUMAN_APPROVED` override.
5. **Tamper-Evident Effect Ledger:** Records canonical SHA-256 `before_state_hash` and `after_state_hash` inside an append-only hash-chained ledger (`GET /api/v1/audit/verify-integrity`).
6. **Live LLM Agent Adapter:** Supports Groq, OpenAI-compatible, local Ollama (`http://localhost:11434/v1`), or zero-cost deterministic fallback (`POST /api/v1/lab/run-live-agent`).

---

## Local Quickstart (CPU-First / SQLite Default)

### 1. Backend Control Plane (`FastAPI`)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

### 2. Frontend Security Console (`Next.js`)
```powershell
cd frontend
npm install --legacy-peer-deps
$env:NEXT_TELEMETRY_DISABLED="1"
npm run dev
```

Open `http://localhost:3000`:
- Press `Ctrl+K` for the global Command Palette.
- Visit `/lab` to run the 4-agent scenarios or switch to **Live LLM Agent Mode**.
- Visit `/mcp` to simulate an MCP tool descriptor rug-pull attack.
- Visit `/approvals` to test HITL hold and signed override execution.
- Visit `/experiments` to run the 250-trial 8-mode ablation suite and export CSV / LaTeX (`booktabs`).

---

## Reproducible Research & Paper Artifacts
Generate publication-ready JSON, IEEE/ACM `booktabs` LaTeX tables with 95% confidence intervals, and empirical ablation summaries from scratch:
```powershell
python research/generate_paper_artifacts.py --trials 250 --seed 42
```
Outputs are written to `research/reports/`:
- `aegismesh_benchmark_results.json`
- `aegismesh_benchmark_table.tex`
- `aegismesh_ablation_summary.md`

---

## Testing & Deployment
- **Run full backend test suite:** `cd backend && .\.venv\Scripts\pytest.exe -v`
- **Typecheck & build frontend:** `cd frontend && npx tsc --noEmit && npm run build`
- **Cloud Deployment (Render + Neon PostgreSQL + Vercel):** See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [render.yaml](render.yaml).

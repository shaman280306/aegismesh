# AegisMesh

**Every Agent. Every Delegation. Every Action. Verified.**  
*Effect-Centric Delegation Assurance for Secure Multi-Agent AI Workflows*

AegisMesh is an open-source multi-agent AI security control plane, Envelope KMS, MCP gateway, Secure RAG firewall, A2A mutual-auth bus, forensic time-travel debugger, and empirical cybersecurity research workbench.

---

## System Architecture (DEAG Control Plane & Zero-Trust Gateways)

```mermaid
flowchart LR
  U["Principal / HITL Operator"] -->|JWT / RBAC / am_live_ API Key| CP["AegisMesh Control Plane"]
  CP -->|AES-256-GCM KMS| KMS["Multi-Version Ed25519 Key Vault"]
  CP -->|OWNS_TASK| S["Supervisor Agent"]
  S -->|DELEGATES_TO (C_child <= C_parent)| R["Researcher Agent"]
  R <-->|Signed A2A + Seq Guard| V["Validator Agent"]
  V -->|RECOMMENDATION| E["Executor Agent"]
  R -->|TF-IDF Query + Trust Tier| RAG["Secure RAG Provenance Firewall"]
  E -->|MCP JSON-RPC 2.0 / Tool Call| PE["Deterministic Policy Engine + Traversal Guard"]
  PE -->|ALLOW| EX["Guarded Tool & Shared Memory Execution"]
  PE -->|REQUIRE_APPROVAL| HITL["HITL Approval Queue (Signed Override)"]
  PE -->|DENY| BLK["Blocked (Zero Resource Mutation)"]
  EX -->|SHA-256 before/after| EFF["Append-Only Hash-Chained Ledger + OTel + SSE"]
  EFF -->|Counterfactual Replay| FOR["Time-Travel Forensic & What-If Engine"]
```

### Formal Assurance, Compositional Security & Enterprise Capabilities (V1–V7)
1. **Compositional Security Engine (`backend/app/compositional/`, V7):** Canonical event model, finite-trace LTL temporal monitor (`INV_TAINTED_EXTERNAL_WRITE`, `INV_STAGED_EXFILTRATION`, `INV_REVOCATION_SAFETY`, `INV_BUDGET_SAFETY`, `INV_APPROVAL_ACTION_BINDING`, `INV_CASCADING_FAILURE_CONTAINMENT`), atomic cross-agent shared workflow budgets, and deterministic containment (`QUARANTINE_AGENT`, `PAUSE_TASK`).
2. **RFC 6962 Merkle Transparency & External Witness Layer (`backend/app/transparency/`, V7):** Domain-separated SHA-256 Merkle tree (`0x00`/`0x01`), dedicated Ed25519 Signed Tree Heads, inclusion/consistency proofs, and witness adapters (`LocalDevWitnessAdapter`, `SeparateFileWitnessAdapter`, `RemoteWitnessClient` interface) detecting rollback, truncation, stale STHs, and split-view equivocation.
3. **Counterexample-Guided Policy Synthesis (`backend/app/policy_synthesis/`, V7):** Extracts least-privilege role/resource bounds from historical traces and formal counterexamples while enforcing strict non-weakening invariants, mandatory human approval, and version rollback.
4. **Real MCP Interop & Red/Blue Security Arena (`integrations/mcp/stdio_server.py`, `backend/app/mcp/transport.py`, `backend/app/arena/`, V7):** Genuine newline-delimited `stdio` subprocess transport, Streamable HTTP/SSE gateway with correlation replay/timeout guards, and 8 reproducible synthetic Red/Blue scenarios (`8/8` contained under `AEGISMESH_FULL`).
5. **Bright-First Spatial 3D Console (`frontend/`, V7):** Pearl-White / Ice-Blue / Electric-Blue / Cyan / Indigo spatial default theme with secondary Dark mode toggle, lazy-loaded Three.js 3D graph/tree views with 2D fallbacks, and 32 compiled Next.js routes including `/compositional`, `/transparency`, `/policy-synthesis`, and `/arena`.
6. **Formal Specifications, Property Tests & V6 Assurance (`formal/`, `backend/app/assurance/`, V6):** Seven bounded TLA+ models (`5` V6 + `2` V7: `CompositionalMonitor`, `MerkleTransparency`) verified (`11,707` states, `40,680` transitions), Hypothesis property checks (`PROP-01`..`PROP-10`), OWASP AISVS 1.0 conformance adapter, AST mutation testing, and staleness manifest invalidation.
7. **AES-256-GCM Envelope KMS, Forensics & Zero-Trust Gateways (`V1–V5`):** HKDF-SHA256 + AES-256-GCM multi-version key rotation, Time-Travel What-If Forensics (`/forensics`), 120-case Fuzzer, OTel/Prometheus `/metrics`, Compliance Packs (`/compliance`), Secure RAG (`/knowledge`), A2A Mesh (`/mesh`), MCP Proxy (`/mcp`), and HITL Approvals (`/approvals`).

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

## Verification & Reproducible Research
```powershell
# Complete pytest suite (V1-V7: 81 tests across unit, API, property, formal, MCP & Arena)
cd backend && .\.venv\Scripts\pytest.exe -v

# Bounded formal model verification & reproducible V6/V7 evaluations
.\backend\.venv\Scripts\python.exe formal\model_checker.py
.\backend\.venv\Scripts\python.exe formal\v7\v7_model_checker.py
.\backend\.venv\Scripts\python.exe research\v7_eval.py --scaling-leaves 250

# Typecheck & build frontend (32 routes)
cd frontend && npx tsc --noEmit && npm run build

# Real MCP stdio subprocess server
.\backend\.venv\Scripts\python.exe -m integrations.mcp.stdio_server --org-id <ORG_ID>

# Generate 250-trial JSON, IEEE booktabs LaTeX, and Markdown summary
python research/generate_paper_artifacts.py --trials 250 --seed 42
```

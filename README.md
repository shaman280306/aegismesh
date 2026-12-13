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

### Formal Assurance & Enterprise Capabilities (V1–V6)
1. **Formal Security Specifications (`formal/`):** Five TLA+ state machines (`CapabilityDelegation`, `KeyRotation`, `HumanApproval`, `AuditLedger`, `McpIntegrity`) verified via bounded explicit-state BFS invariant checking (`9,079` states, `24,557` transitions) with explicit assumptions and fault counterexamples.
2. **Executable Property-Based & Regression Verification (`backend/tests/property/`):** Hypothesis generators & stateful state machines (`PROP-01`..`PROP-10`) plus permanent regression fixtures (`REG-01`..`REG-03`).
3. **Independent Conformance & Mutation Evaluation (`backend/app/assurance/`):** Pluggable `SecurityTargetAdapter` referencing curated OWASP AISVS 1.0 controls (`PASS`/`FAIL`/`NOT_TESTED`/`NOT_APPLICABLE`/`INCONCLUSIVE`), 14 adversarial scenario families (`ADV-01`..`ADV-14`), 8-mutant isolated source mutation suite (`7/8` = `87.5%` killed), and SHA-256 manifest staleness invalidation.
4. **AES-256-GCM Envelope KMS, Forensics & Zero-Trust Gateways (`V1–V5`):** HKDF-SHA256 + AES-256-GCM multi-version key rotation, Time-Travel What-If Forensics (`/forensics`), 120-case Fuzzer, OTel/Prometheus `/metrics`, Compliance Packs (`/compliance`), Secure RAG (`/knowledge`), A2A Mesh (`/mesh`), MCP Proxy (`/mcp`), and HITL Approvals (`/approvals`).
5. **V6 Assurance Workbench UI:** Dedicated Next.js views for `/assurance`, `/formal`, `/conformance`, `/regressions`, and `/research`.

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
# Complete pytest suite (V1-V6, including Hypothesis property & regression tests)
cd backend && .\.venv\Scripts\pytest.exe -v

# Bounded formal model verification & V6 empirical mutation/research evaluation
.\backend\.venv\Scripts\python.exe formal\model_checker.py
.\backend\.venv\Scripts\python.exe research\v6_assurance_eval.py

# Typecheck & build frontend
cd frontend && npx tsc --noEmit && npm run build

# Generate 250-trial JSON, IEEE booktabs LaTeX, and Markdown summary
python research/generate_paper_artifacts.py --trials 250 --seed 42
```

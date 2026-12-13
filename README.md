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

### Enterprise Security Capabilities (V1–V5)
1. **AES-256-GCM Envelope KMS & Automated Key Rotation (`backend/app/core/kms.py`):** Derives KEKs via HKDF-SHA256 from `AEGIS_SECRET_KEY`, wraps per-agent Ed25519 keys in `agent_key_versions`, and supports zero-downtime key rotation (`ROTATING_GRACE`) and instant version revocation.
2. **Time-Travel Forensic Replay & Counterfactual What-If Simulator (`/forensics`):** Reconstructs step-by-step execution timelines and replays historical attack tasks against candidate policy rules (`PREVENTED_BY_WHAT_IF`) without mutating production audit records.
3. **Adversarial Fuzzing & Path-Traversal Hardening (`/experiments`):** Deterministic 120-case security fuzzer across 6 evasion classes (Unicode zero-width smuggling, Base64/JSON encapsulation, `posixpath.normpath` `../` traversal, clock-skew expiry races, nonce replay collisions, and malformed MCP JSON-RPC), plus a 500-op sequential & burst load benchmark.
4. **OpenTelemetry Spans, Prometheus `/metrics` & Signed Compliance Packs (`/compliance`):** Tracks per-stage latency (`identity_ms`, `delegation_ms`, `provenance_ms`, `policy_ms`, `effect_hash_ms`), exports Prometheus metrics, and generates HMAC-SHA256 attested **OWASP Agentic Top 10 (2026)**, **NIST AI RMF 1.0**, and **SOC 2 Type II** evidence packs.
5. **Zero-Trust Gateways & Auth (`V1–V4`):** Enterprise `/login` + `am_live_` API Key Vault, Secure RAG Firewall (`/knowledge`), A2A Mutual-Auth & ASI05 Memory Guard (`/mesh`), MCP JSON-RPC 2.0 Proxy (`/mcp`), HITL Approvals (`/approvals`), Live SSE SOC (`/dashboard`), and Groq/OpenAI/Ollama Live LLM Mode (`/lab`).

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
# Complete pytest suite (V1-V5)
cd backend && .\.venv\Scripts\pytest.exe -v

# Typecheck & build frontend
cd frontend && npx tsc --noEmit && npm run build

# Generate 250-trial JSON, IEEE booktabs LaTeX, and Markdown summary
python research/generate_paper_artifacts.py --trials 250 --seed 42
```

# AegisMesh

**Every Agent. Every Delegation. Every Action. Verified.**  
*Effect-Centric Delegation Assurance for Secure Multi-Agent AI Workflows*

AegisMesh is an open-source multi-agent AI security control plane and reproducible cybersecurity research workbench. It enforces deterministic, fail-closed authorization across autonomous agent delegation chains by combining:

1. **Ed25519 Cryptographic Capability Attenuation** — Every delegation edge (`DELEGATES_TO`) issues an Ed25519-signed capability token bound to a task, action subset, resource sub-scope, expiration, and single-use/bounded nonce.
2. **Cross-Agent Provenance Taint Tracking (DEAG)** — Tracks `TRUSTED_PRINCIPAL`, `VERIFIED_INTERNAL`, `UNTRUSTED_EXTERNAL`, `TAINTED_INJECTION`, and `HUMAN_APPROVED` lineage across multi-agent hops.
3. **Deterministic Fail-Closed Policy Engine** — Pure-Python policy evaluator (`BasePolicyEvaluator`) independent of LLM reasoning, blocking tainted mutations and privilege escalations.
4. **Tamper-Evident Before/After Effect Hashing** — Computes canonical SHA-256 `before_state_hash` and `after_state_hash` on protected resources and chains all audit records in an append-only SHA-256 ledger.
5. **CPU-First Behavioral ML Anomaly Detection** — Advisory Isolation Forest & Random Forest anomaly scoring on 8 behavioral telemetry features (strictly separated from deterministic access control).

## Quick Start (Local CPU / SQLite Mode)

### 1. Backend Control Plane (`FastAPI`)
```powershell
cd backend
.\.venv\Scripts\activate
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

### 2. Frontend Security Console (`Next.js`)
```powershell
cd frontend
$env:NEXT_TELEMETRY_DISABLED="1"
npm run dev
```
Open `http://localhost:3000` in your browser and launch the **Attack Simulation Lab** (`/lab`) or **Benchmark Matrix** (`/experiments`) to run live 4-agent workflows and inspect real database-backed telemetry.

### 3. Run Automated Verification Suite
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

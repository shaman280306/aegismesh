# AegisMesh

**Every Agent. Every Delegation. Every Action. Verified.**

*Effect-Centric Delegation Assurance for Secure Multi-Agent AI Workflows*

[![CI](https://github.com/shaman280306/aegismesh/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shaman280306/aegismesh/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0%20V1--V7-1D4ED8)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-059669)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11-3776AB)](backend/requirements.txt)
[![TypeScript](https://img.shields.io/badge/TypeScript-Next.js%2015.5.29-0F172A)](frontend/package.json)

**Live Demo & Quick Links:** [![Live App](https://img.shields.io/badge/Live%20App-Vercel-0F172A?style=flat-square)](https://aegismesh-mocha.vercel.app) [![API Docs](https://img.shields.io/badge/API%20Docs-Swagger-1D4ED8?style=flat-square)](https://aegismesh-api.onrender.com/docs) [![OpenAPI Schema](https://img.shields.io/badge/OpenAPI-JSON-2563EB?style=flat-square)](https://aegismesh-api.onrender.com/openapi.json) [![Health Check](https://img.shields.io/badge/Health-API%20Status-059669?style=flat-square)](https://aegismesh-api.onrender.com/api/v1/health) [![GitHub Repo](https://img.shields.io/badge/GitHub-Repository-1E293B?style=flat-square)](https://github.com/shaman280306/aegismesh) [![Release v1.0.0](https://img.shields.io/badge/Release-v1.0.0-4338CA?style=flat-square)](https://github.com/shaman280306/aegismesh/releases/tag/v1.0.0)

AegisMesh (`shaman280306/aegismesh`) is an open-source **security control plane** for multi-agent AI systems. Rather than orchestrating agent prompts and trusting model self-regulation, AegisMesh enforces cryptographic capability attenuation, provenance-aware retrieval and memory firewalls, mutually authenticated agent-to-agent messaging, fail-closed tool authorization, temporal compositional monitoring, and tamper-evident audit transparency across multi-step agent delegations.

[Architecture](ARCHITECTURE.md) · [Security Model](SECURITY.md) · [Formal Verification](FORMAL_VERIFICATION.md) · [Reproducibility](REPRODUCIBILITY.md) · [Research Methodology](RESEARCH_METHODOLOGY.md) · [Limitations](docs/V7_LIMITATIONS.md)

## Production Deployment (Live)

| Layer | Platform | URL / Endpoint | Notes |
| :--- | :--- | :--- | :--- |
| Frontend Console | Vercel (Next.js) | [https://aegismesh-mocha.vercel.app](https://aegismesh-mocha.vercel.app) | Spatial 3D DEAG, LTL Monitor, Merkle Log, Red/Blue Arena |
| Backend Control Plane | Render (FastAPI, Python 3.11.9) | [https://aegismesh-api.onrender.com](https://aegismesh-api.onrender.com) | Fail-closed auth (`REQUIRE_AUTH=true`), CORS-locked |
| Interactive API Docs | Swagger / OpenAPI 3.1 | [https://aegismesh-api.onrender.com/docs](https://aegismesh-api.onrender.com/docs) ([OpenAPI JSON](https://aegismesh-api.onrender.com/openapi.json)) | Full REST & telemetry surface |
| Health Endpoint | FastAPI | [https://aegismesh-api.onrender.com/api/v1/health](https://aegismesh-api.onrender.com/api/v1/health) | Live status check |
| Database | Neon (Serverless PostgreSQL) | Managed (US East Ohio) | Alembic V1–V7 transactional migrations |

> Note: The Render backend runs on the free tier and sleeps when inactive; the first API request may take ~30–50 seconds to wake up. Production auth is enforced (`REQUIRE_AUTH=true`, `AUTO_SEED_DEMO=false`). See [Architecture](./ARCHITECTURE.md), [Security Policy](./SECURITY.md), and [Deployment Guide](./docs/DEPLOYMENT.md).

---

## Why Multi-Agent Systems Need a Security Control Plane

Single-agent guardrails break down when workflows span supervisors, planners, retrievers, validators, and tool executors:

1. **Delegated Authority Amplification:** Downstream agents often inherit ambient credentials or overly broad scopes rather than strictly attenuated subsets of a parent capability.
2. **Cross-Agent Privilege Escalation:** Prompt injection in one low-privilege researcher or retriever can coerce a higher-privilege executor into mutating or exfiltrating sensitive resources.
3. **Uncontrolled Tool Execution:** Standard orchestration loops forward LLM-generated JSON arguments directly to tools without checking canonicalized URI boundaries or tool-descriptor integrity.
4. **Sensitive-Data Exfiltration:** Indirect prompt injections disguised inside external documents or tool responses trigger outbound writes, exports, or audit deletions unless downstream mutations are provenance-gated.
5. **Untrusted Retrieval and Provenance Laundering:** Poisoned RAG chunks or shared workflow memory entries contaminate future planning steps when trust tiers are discarded across agent handoffs.
6. **Replay and Stale Authorization:** Captured capability tokens, re-sent A2A envelopes, expired human approvals, or post-approval taint events invalidate naive stateless checks.
7. **Inadequate Auditability:** Mutable application logs cannot prove whether a blocked action mutated state or whether a historical database prefix was truncated.
8. **Human Approval Bypass:** Coarse boolean approval flags allow an operator override granted for one benign resource to authorize different targets or survive subsequent prompt-injection taint.

---

## The AegisMesh Approach

Ordinary agent frameworks focus on **execution ergonomics**: routing prompts, chaining tool calls, and managing conversational memory. AegisMesh is designed as an **effect-centric security control plane** sitting at the authorization and state-transition boundary:

- **Deterministic Policy Separated from Probabilistic ML:** Fail-closed authorization ([`backend/app/policies/engine.py`](backend/app/policies/engine.py)) depends strictly on cryptographic capability proofs, lineage taint, and policy rules. Scikit-learn behavioral anomaly scoring ([`backend/app/analytics/`](backend/app/analytics/)) is advisory only and never overrides or weakens a `DENY` decision.
- **Effect-Centric Verification:** Guarded executions record and compare before/after SHA-256 resource state digests across the guarded execution boundary ([`backend/app/effects/`](backend/app/effects/)). Equality (`before_state_hash == after_state_hash`) indicates that the measured resource state was unchanged across that observation boundary, without claiming that no external or transient out-of-band mutation occurred.
- **Fail-Closed Defaults:** Missing capabilities, unknown principals, expired/replayed nonces, revoked key versions, URI path traversal, MCP descriptor drift, out-of-order compositional events, or cross-tenant IDs deterministically deny execution.

---

## System Architecture

### Control Plane & Verification Architecture

```mermaid
flowchart LR
  U["Principal / HITL Operator"] -->|"JWT / RBAC / am_live_ Key"| CP["AegisMesh Control Plane"]
  CP -->|"HKDF + AES-256-GCM"| KMS["Envelope KMS & Key Vault"]
  CP -->|"OWNS_TASK"| S["Supervisor Agent"]
  S -->|"DELEGATES_TO attenuated scope"| R["Researcher Agent"]
  R -->|"TF-IDF + Trust Tier"| RAG["Secure RAG Provenance Firewall"]
  R -->|"Signed A2A + Seq Guard"| V["Validator Agent"]
  V -->|"Signed Handover"| E["Executor Agent"]
  E -->|"MCP JSON-RPC / Tool Call"| PE["Policy Engine, URI Guard & LTL Monitor"]
  PE -->|"ALLOW"| EX["Guarded Execution & Memory Guard"]
  PE -->|"REQUIRE_APPROVAL"| HITL["HITL Queue & Signed Override"]
  HITL -->|"Tuple-Bound Re-Check"| PE
  PE -->|"DENY"| BLK["Containment & Agent Quarantine"]
  EX -->|"SHA-256 State Delta"| LEDGER["Hash-Chained Audit Ledger & Merkle Log"]
  LEDGER -->|"Counterfactual Dry-Run"| FOR["Time-Travel Forensic Replay"]
```

### Authorization & Containment Decision Lifecycle

```mermaid
flowchart TD
  REQ["Tool Call or MCP Request"] --> AUTH["Verify Ed25519 Signature, Nonce, Key Version & Tenant"]
  AUTH -->|"Invalid or Revoked"| DENY["DENY + Security Alert"]
  AUTH -->|"Valid"| MCP["Verify MCP SHA-256 Descriptor & URI Normalization"]
  MCP -->|"Drift or Traversal"| DENY
  MCP -->|"Clean"| PROV["Inspect DEAG Lineage Taint & Compositional LTL / Budget"]
  PROV -->|"Untrusted Taint on Mutation"| HITL["REQUIRE_APPROVAL or QUARANTINE / PAUSE"]
  PROV -->|"Budget Exceeded or Staged Exfil"| DENY
  PROV -->|"Policy & Scope Satisfied"| EXEC["Execute + Record SHA-256 Before/After Effect"]
```

---

## Core Capabilities

| Engineering Domain | What Is Implemented | Primary Paths |
| :--- | :--- | :--- |
| **Authorization & Delegation** | 5-invariant Ed25519 capability attenuation (action/resource subset narrowing, TTL bounds, depth limits, single-use persistent nonces), URL/NFKC/zero-width URI normalization (`DENY_PATH_TRAVERSAL`), and deterministic fail-closed policy evaluation. | [`backend/app/capabilities/`](backend/app/capabilities/), [`backend/app/delegation/`](backend/app/delegation/), [`backend/app/policies/`](backend/app/policies/) |
| **Envelope KMS & Key Rotation** | HKDF-SHA256 KEK + AES-256-GCM per-key DEKs with AAD tenant/agent/version binding; zero-downtime `ACTIVE` -> `ROTATING_GRACE` -> `REVOKED` key rotation. | [`backend/app/core/kms.py`](backend/app/core/kms.py), [`backend/app/identity/`](backend/app/identity/) |
| **Secure Agent Communication** | Ed25519 A2A envelopes with monotonic `seq_num` anti-replay + ASI05 shared workflow memory taint guard; MCP JSON-RPC 2.0 proxy, genuine `stdio` subprocess server, Streamable HTTP/SSE transport with correlation replay (`-32005`) & timeout (`-32006`) guards, and SHA-256 tool descriptor pinning (`-32003`). | [`backend/app/a2a/`](backend/app/a2a/), [`backend/app/mcp/`](backend/app/mcp/), [`integrations/mcp/`](integrations/mcp/) |
| **Secure Retrieval (RAG Firewall)** | CPU-native TF-IDF retrieval firewall tagging documents/chunks with `VERIFIED_INTERNAL`, `EXTERNAL_UNVERIFIED`, and `POISON_QUARANTINED`, automatically propagating lowest observed trust tier into the task DEAG graph. | [`backend/app/rag/`](backend/app/rag/) |
| **Forensic Observability & Telemetry** | ORM `before_flush` append-only enforcement, thread-serialized SHA-256 audit hash chaining with rollback-safe tail cache eviction, before/after state effect records, time-travel step scrubbers, read-only "What-If" policy counterfactual replay, OTel spans, SSE live posture stream, Prometheus `/metrics`, and HMAC-signed compliance packs. | [`backend/app/audit/`](backend/app/audit/), [`backend/app/effects/`](backend/app/effects/), [`backend/app/forensics/`](backend/app/forensics/), [`backend/app/core/telemetry.py`](backend/app/core/telemetry.py) |
| **V7 Compositional & Transparent Assurance** | Canonical compositional event runtime, finite-trace LTL monitor (`G`, `F`, `X`, `U` across `INV_TAINTED_EXTERNAL_WRITE`, `INV_STAGED_EXFILTRATION`, `INV_REVOCATION_SAFETY`, `INV_BUDGET_SAFETY`, `INV_APPROVAL_ACTION_BINDING`, `INV_CASCADING_FAILURE_CONTAINMENT`), atomic cross-agent workflow budgets, deterministic containment (`QUARANTINE_AGENT`, `PAUSE_TASK`), RFC 6962-style domain-separated Merkle tree (`0x00`/`0x01`) + Ed25519 Signed Tree Heads + witness adapters (`LocalDevWitnessAdapter`, `SeparateFileWitnessAdapter`, `RemoteWitnessClient`), strictly non-weakening policy synthesis, and 8-scenario synthetic Red/Blue Arena. | [`backend/app/compositional/`](backend/app/compositional/), [`backend/app/transparency/`](backend/app/transparency/), [`backend/app/policy_synthesis/`](backend/app/policy_synthesis/), [`backend/app/arena/`](backend/app/arena/) |

---

## V1–V7 Engineering Evolution

| Release | Engineering Problem Addressed | Architectural Addition | Reference |
| :--- | :--- | :--- | :--- |
| **V1** | Unconstrained agent delegation & unverified side effects | Modular FastAPI DEAG control plane, Ed25519 capability attenuation, deterministic policy engine, SHA-256 ledger & effects, 4-agent simulator, advisory Isolation Forest ML | [CHANGELOG](CHANGELOG.md) |
| **V2** | Tool descriptor poisoning ("rug pulls") & unapproved risky actions | MCP JSON-RPC 2.0 proxy with SHA-256 descriptor pinning, HITL cryptographic overrides, JWT RBAC + token-bucket rate limiting, 250-trial ablation suite | [CHANGELOG](CHANGELOG.md) |
| **V3** | Cloud database compatibility & real LLM tool execution | Postgres/SQLite URL normalization, OpenAI/Groq/Ollama live agent adapter, LangGraph middleware, IEEE/ACM LaTeX paper artifact generator | [CHANGELOG](CHANGELOG.md) |
| **V4** | Multi-tenant SaaS auth, RAG poisoning & A2A spoofing | Enterprise login & `am_live_` API key vault, TF-IDF Secure RAG Provenance Firewall, Ed25519 A2A bus + shared memory guard, SSE OWASP posture stream | [CHANGELOG](CHANGELOG.md) |
| **V5** | Plaintext key storage, post-incident forensics & evasion mutations | AES-256-GCM Envelope KMS & key rotation, Time-Travel What-If counterfactual replay, 120-case 6-class fuzzer, OTel/Prometheus `/metrics`, compliance evidence packs | [CHANGELOG](CHANGELOG.md) |
| **V6** | Protocol invariant drift & silent security regressions | 5 TLA+ specs + Python BFS checker, Hypothesis property tests (`PROP-01`..`PROP-10`), `REG-01`..`REG-03`, OWASP AISVS 1.0 self-assessment adapter, isolated AST mutation runner, staleness manifests | [FORMAL_VERIFICATION](FORMAL_VERIFICATION.md) |
| **V7 + Security Closeout (`v1.0.0`)** | Multi-hop compositional risks, log rollback, transport interop & publication hardening | Finite-trace LTL monitor & atomic budgets, RFC 6962 Merkle transparency & witness adapters, non-weakening policy synthesis, MCP `stdio`/Streamable HTTP, Red/Blue Arena, TLA+ TLC verification of V7 models, P0–P3 security closeout & `Apache-2.0` licensing | [V7 Architecture](docs/V7_ARCHITECTURE.md) |

---

## Formal Assurance & Verification

AegisMesh keeps **actual TLA+ TLC model checking**, **Python bounded explicit-state BFS**, **property-based testing**, and **AST mutation evaluation** strictly separate rather than blending counts:

| Verification Layer | Tooling & Scope | Measured Results | Explicit Boundaries |
| :--- | :--- | :--- | :--- |
| **V7 Formal Models (TLA+ TLC)** | Eclipse Temurin JDK 21 + `tla2tools.jar` against `formal/v7/*.tla` | `CompositionalMonitor.tla` (`MaxBudget=3`, `lastStep` abstraction, Phase 4B.2): `739,477,130` generated, `7,700,383` distinct, depth `13`, `0` queued, `exit 0`, `5` safety invariants; `4/4` intentional negative fault-injection models tripped their expected invariant violations (`exit 12`).<br>`MerkleTransparency.tla` (`MAX_LEAVES=3`, Phase 4C): `11,464,491` generated, `3,501,631` distinct, depth `25`, `0` queued, `exit 0`, `6` state invariants + `3` action properties; `3/3` intentional negative fault-injection models tripped their expected invariant violations (`exit 12`). | Finite state bounds (`MaxBudget=3`, `MAX_LEAVES=3`); symbolic signatures/hashes (Ed25519/SHA-256 not verified); full temporal liveness incomplete; intentional negative fault-injection runs expect `exit 12` (distinct from clean model runs at `exit 0`); a fresh uncached `CompositionalMonitor` rerun hit local CPU limits without completion claim. |
| **Bounded Python Explicit-State BFS** | `formal/model_checker.py` (V6) & `formal/v7/v7_model_checker.py` (V7) | V6 (`5/5 PASSED`): `9,079` distinct states, `24,557` transitions, `5/5` fault counterexamples.<br>V7 (`2/2 PASSED`): `2,628` distinct states (`1,865` + `763`), `16,123` transitions, `7/7` fault counterexamples. | Deterministic finite-state sanity checker running in CI; distinct from TLC and not an unbounded proof. |
| **Executable Pytest & Property Suite** | `pytest` + `hypothesis==6.122.3` across `39` test files | **`86 passed, 0 failed, 0 skipped`** (`pytest -v`), including `PROP-01`..`PROP-10`, `REG-01`..`REG-03`, and Phase 5 P0–P3 security regression tests. | Bounded randomized exploration; tests finite scenarios in isolated SQLite fixtures. |
| **AST/Source Mutation & Conformance** | `backend/app/assurance/` (`mutation.py`, `conformance.py`, `scenarios.py`) | **`7/8` (`87.5%`)** targeted security mutants killed (`MUT-08` equivalent under `_AUTHZ_LOCK`); `14/14` adversarial scenarios contained (`N=5` seeds). | Self-assessment interface referencing OWASP AISVS 1.0 concepts; **not** external OWASP certification. |

<details>
<summary>Formal Verification Details, Counterexamples Discovered, and Unproven Properties</summary>

1. **Counterexamples Found During Formal Modeling:**
   - **Audit Prefix-Truncation (`AuditLedger.tla`):** BFS caught `INIT -> Append(p1) -> Append(p1) -> TamperReorder -> TamperDeleteFirst`, demonstrating that stateless local hash chains cannot detect tail truncation without an external checkpoint anchor.
   - **Post-Approval Taint (`HumanApproval.tla` / `REG-01`):** Caught scenarios where an earlier `HUMAN_APPROVED` override remained valid after a newer `TAINTED_INJECTION` event; resolved by monotonic timestamp comparison and single-use approval binding.
   - **Rollback Tail-Cache Poisoning (`REG-02`):** Hypothesis `PROP-07` caught stale `_CHAIN_TAIL_CACHE` entries after SQLAlchemy session rollbacks; resolved via `after_rollback` cache eviction hooks.
2. **Intentional Negative Fault-Injection Checks:** Isolated fault-injection TLA+ and Python BFS variants deliberately disable guards (such as staged taint, budget limits, quarantine, approval pause, rollback, split-view, or signature checks) to confirm invariants are falsifiable; TLC `exit 12` on those negative models is the expected violation signal, distinct from the clean production specification runs (`exit 0`).
3. **Detailed Scope Documents:** See [FORMAL_VERIFICATION.md](FORMAL_VERIFICATION.md), [formal/VERIFICATION_RESULTS.md](formal/VERIFICATION_RESULTS.md), [formal/MODEL_ASSUMPTIONS.md](formal/MODEL_ASSUMPTIONS.md), [V6_LIMITATIONS.md](V6_LIMITATIONS.md), and [docs/V7_LIMITATIONS.md](docs/V7_LIMITATIONS.md).

</details>

---

## Security Model & Threat Boundaries

AegisMesh enforces defense-in-depth at the application control-plane boundary ([SECURITY.md](SECURITY.md)):

- **Authentication & RBAC (`backend/app/core/authz.py`, `backend/app/api/v1/auth.py`):** HS256 JWT credentials (`OWNER`, `ADMIN`, `RESEARCHER`, `VIEWER`) and SHA-256 hashed scoped Service API keys (`am_live_...`). Joining an existing organization via `/api/v1/auth/register` requires an authenticated `OWNER` or `ADMIN` JWT of that organization (`403 ORG_JOIN_REQUIRES_ADMIN` otherwise); only an `OWNER` may provision another `OWNER`. Passwords use PBKDF2-HMAC-SHA256 (`600,000` iterations).
- **Tenant Isolation & Actor Binding:** Control-plane operational routers and core services apply `assert_org_access(actor, organization_id)` and `organization_id` ownership checks (verified across tested routes including auth, agents, tasks, delegations, provenance, RAG, effects, approvals, forensics, compositional monitors, transparency, policy synthesis, arena, and tenant-scoped `/api/v1/metrics`), bind `approvals` reviewer attribution to the authenticated JWT `actor.user_id`, and cover cross-tenant denial paths in the test suite.
- **Production Fail-Closed Configuration (`backend/app/core/config.py`):** When `APP_ENV=production`, startup validation fails closed unless `DEBUG=false`, `REQUIRE_AUTH=true`, `AUTO_SEED_DEMO=false`, `AEGIS_SECRET_KEY` is explicit and >= 32 characters, and no wildcard CORS origins or subdomain regexes (`*` / `*.vercel.app`) are active. `/api/v1/auth/bootstrap` and `/api/v1/auth/demo-session` reject requests with `403 DEMO_BOOTSTRAP_DISABLED` whenever `REQUIRE_AUTH=true`, `AUTO_SEED_DEMO=false`, or in production.
- **Outbound SSRF Containment (`backend/app/core/url_safety.py`):** User-supplied outbound endpoints in `LiveMultiAgentRunner` (`POST /api/v1/lab/run-live-agent`) and `RemoteWitnessClient` enforce HTTPS-only schemes, credential rejection, port allowlists (`443`, `8443`), DNS and IP blocking for loopback/private/link-local/metadata ranges (`169.254.169.254`), disabled HTTP redirects (`follow_redirects=False`), and bounded payload reads.
- **Transport & Logging Hygiene (`backend/app/main.py`, `backend/app/core/rate_limit.py`, `backend/app/core/logging.py`):** `SecurityHeadersMiddleware` emits `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on `/api/`, and production `HSTS`; `RateLimitMiddleware` protects mutating/auth routes with bounded LRU bucket eviction; `JsonFormatter` redacts `Bearer` and `am_live_` / API key patterns.
- **Assurance Boundary Honesty:** No independent third-party penetration test or security audit has been performed. Frontend sessions currently store JWTs in browser `localStorage` (`aegismesh_v4_session`, with header-authenticated `fetch` SSE and zero `dangerouslySetInnerHTML`/`eval` sinks found in static grep); migrating to `HttpOnly` cookies is tracked as post-launch hardening.

---

## Technology Stack

| Layer | Technologies Used (Verified in Manifests) |
| :--- | :--- |
| **Backend** | Python `3.11`, FastAPI `0.115.6`, Uvicorn `0.32.1`, Pydantic `2.10.4` / `pydantic-settings 2.7.0`, SQLAlchemy `2.0.36`, Alembic `1.14.0`, `psycopg[binary] 3.2.4` / SQLite (`37` relational tables, `113` API routes) |
| **Frontend** | Next.js `15.5.29` (App Router, `30` `page.tsx` routes / `34` build targets), React `19`, TypeScript `^5.7.3`, Tailwind CSS `^3.4.17` (Bright-First theme + Dark mode toggle), React Flow (`@xyflow/react`), Recharts, Three.js (`SpatialAgentNetwork3D`, `MerkleTree3D` with 2D fallbacks), Lucide Icons |
| **AI & Agent Integration** | OpenAI-compatible HTTP adapter via `httpx 0.28.1` (Groq / OpenAI / local Ollama + deterministic fallback), LangGraph middleware (`integrations/langgraph/`), MCP `stdio` + JSON-RPC 2.0 + Streamable HTTP/SSE (`integrations/mcp/`), Python SDK (`sdk/aegismesh/`), scikit-learn `1.6.0` (TF-IDF + Isolation Forest) |
| **Cryptography** | `cryptography 44.0.0` (Ed25519, HKDF-SHA256, AES-256-GCM), `PyJWT 2.10.1` (`HS256`), Python `hashlib` (SHA-256 audit chains, RFC 6962 Merkle hashes, 600k PBKDF2) |
| **Formal Methods** | TLA+ specifications (`formal/` & `formal/v7/`), TLC (`tla2tools.jar`, Eclipse Temurin JDK 21 verified offline), mirrored Python explicit-state BFS checkers (`formal/model_checker.py`, `formal/v7/v7_model_checker.py`) |
| **Testing & Assurance** | `pytest 8.3.4`, `hypothesis 6.122.3`, deterministic adversarial fuzzer (`simulator/fuzzer/`), benchmark runner (`simulator/runner/`), AST mutation & AISVS conformance engine (`backend/app/assurance/`) |
| **Observability** | In-process OpenTelemetry-style latency spans, Prometheus text exposition (`/api/v1/metrics`), SSE telemetry streaming (`/api/v1/stream/events`), structured JSON logging |
| **Infrastructure & CI** | GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), Render blueprint ([`render.yaml`](render.yaml)), Vercel config ([`frontend/vercel.json`](frontend/vercel.json)), optional Dockerfiles (`infrastructure/docker/`, `docker-compose.yml`) |

---

## Repository Structure

```text
aegismesh/
├── backend/
│   ├── alembic/                 # Schema migrations (head: c081cbac5730)
│   ├── app/
│   │   ├── a2a/                 # Ed25519 A2A bus & shared memory taint guard
│   │   ├── arena/               # 8 synthetic Red-Team / Blue-Team scenarios
│   │   ├── assurance/           # Conformance adapter, AST mutation, manifests
│   │   ├── audit/ & effects/    # Append-only hash chains & SHA-256 state proofs
│   │   ├── capabilities/        # Attenuation & URI traversal canonicalization
│   │   ├── compositional/       # Canonical events, LTL monitor, shared budgets
│   │   ├── core/                # Config, authz, Envelope KMS, SSRF guard, OTel
│   │   ├── forensics/           # Time-travel timelines & What-If replay
│   │   ├── mcp/                 # JSON-RPC proxy & Streamable HTTP/SSE handler
│   │   ├── policy_synthesis/    # Non-weakening counterexample policy synthesis
│   │   ├── rag/                 # Provenance-tagged TF-IDF retrieval firewall
│   │   └── transparency/        # RFC 6962 Merkle log, STHs & witness adapters
│   └── tests/                   # 39 test files (86 tests incl. property & P0-P3)
├── frontend/src/app/            # 30 App Router views (/compositional, /transparency, /policy-synthesis, /arena, /forensics, /compliance, /knowledge, /mesh, /mcp, /approvals)
├── formal/                      # 5 V6 + 2 V7 TLA+ specs & Python BFS checkers
├── integrations/                # LangGraph, MCP (stdio/HTTP), LLM agent adapters
├── sdk/aegismesh/               # Typed Python client & decorators
├── simulator/                   # 4-agent workflows, 120-case fuzzer & benchmarks
├── research/                    # Evaluation scripts, datasets, JSON/CSV/LaTeX outputs
└── docs/                        # Threat model, protocol specs, limitations & deploy
```

---

## Local Quickstart (CPU-First Development Mode)

> **Development vs. Production:** Local development defaults (`APP_ENV=development`, SQLite `aegismesh_dev.db`, `REQUIRE_AUTH=false`, `AUTO_SEED_DEMO=true`, single-worker `--workers 1`) are strictly for local evaluation and require **no GPU, Docker, or paid API keys**. Production deployments (`APP_ENV=production`) reject insecure defaults at startup.

### Prerequisites
- Python `3.11+`
- Node.js `22+` and `npm`

### 1. Backend Environment & Migrations (Terminal 1)

```powershell
# Clone repository and configure local environment from <REPO_ROOT>
git clone https://github.com/shaman280306/aegismesh.git
cd aegismesh
Copy-Item .env.example .env

# Create virtual environment and install dependencies
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -r requirements.txt

# Apply database migrations (SQLite default) and start control plane (runs in foreground)
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

### 2. Frontend Setup & Startup (Second Terminal at Repository Root)

Leave the backend running in Terminal 1. Open a **second PowerShell terminal at the repository root** (`aegismesh/`), then run:

```powershell
cd frontend
# --legacy-peer-deps is required for React 19 peer dependency compatibility
npm install --legacy-peer-deps
$env:NEXT_TELEMETRY_DISABLED = "1"
npm run dev
```

### Local Service URLs
- **Frontend Console:** `http://127.0.0.1:3000`
- **Backend OpenAPI Docs:** `http://127.0.0.1:8000/docs`
- **Health Check:** `http://127.0.0.1:8000/api/v1/health`

---

## Testing & Reproducibility Commands

Run these commands directly from `<REPO_ROOT>` to reproduce all local verification checks:

> **Note on Tracked Artifacts:** The formal model-checker and research evaluation commands below may regenerate tracked JSON, CSV, or LaTeX outputs in place (`formal/` and `research/reports/`). Inspect `git status` and preserve or back up existing verified artifacts before running them.

```powershell
# 1. Full backend regression, property, and Phase 5 security suite (observed: 86 passed)
cd backend
.\.venv\Scripts\pytest.exe -v

# 2. Frontend TypeScript check & Next.js production bundle (observed: 34/34 build targets)
cd ..\frontend
$env:NEXT_TELEMETRY_DISABLED = "1"
npx tsc --noEmit
npm run build

# 3. Python bounded explicit-state formal checks (V6 + V7 BFS)
cd ..
$env:PYTHONPATH = "backend;."
.\backend\.venv\Scripts\python.exe formal\model_checker.py
.\backend\.venv\Scripts\python.exe formal\v7\v7_model_checker.py

# 4. Isolated database migration round-trip (temporary SQLite file)
cd backend
$env:DATABASE_URL = "sqlite:///./tmp_migration_check.db"
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic downgrade base
.\.venv\Scripts\python.exe -m alembic upgrade head
Remove-Item .\tmp_migration_check.db -Force
Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue

# 5. Reproducible empirical evaluations & MCP stdio server
cd ..
$env:PYTHONPATH = "backend;."
.\backend\.venv\Scripts\python.exe research\v7_eval.py --scaling-leaves 250
.\backend\.venv\Scripts\python.exe research\generate_paper_artifacts.py --trials 250 --seed 42
.\backend\.venv\Scripts\python.exe -m integrations.mcp.stdio_server --org-id <ORG_ID>
```

---

## Research & Engineering Methodology

AegisMesh treats multi-agent safety enforcement as an empirical systems problem backed by deterministic evaluation harnesses:

- **Ablation & Prompt-Injection Benchmarks:** `research/generate_paper_artifacts.py` runs seeded multi-mode ablations (exporting JSON, CSV, and IEEE `booktabs` LaTeX tables); `simulator/adapters/` evaluates curated AgentDojo/InjecAgent payloads.
- **V7 Compositional, Merkle & Arena Suite (`research/v7_eval.py`):** Evaluates compositional containment vs. single-step baselines (`N=25` synthetic multi-hop trials), RFC 6962 scaling up to `250` leaves, policy synthesis candidate tradeoffs, and `8` Red-Team/Blue-Team Arena scenarios (`research/reports/v7_evaluation_results.json`).
- **Methodology References:** [RESEARCH_METHODOLOGY.md](RESEARCH_METHODOLOGY.md), [ASSURANCE_METHODOLOGY.md](ASSURANCE_METHODOLOGY.md), [CONFORMANCE_MAPPING.md](CONFORMANCE_MAPPING.md), [docs/V7_RESEARCH_METHODOLOGY.md](docs/V7_RESEARCH_METHODOLOGY.md), and [docs/EXPERIMENT_PROTOCOL.md](docs/EXPERIMENT_PROTOCOL.md).

---

## Current Readiness, Limitations & Roadmap

| Maturity Category | Capabilities & Status |
| :--- | :--- |
| **Implemented & Locally Verified** | Control-plane enforcement (`86/86` pytest), JWT/API-key auth & tenant isolation, Envelope KMS & rotation, SSRF URL safety, Time-Travel What-If replay, compositional LTL & shared budgets, RFC 6962 Merkle proofs, non-weakening policy synthesis, Alembic migrations (`c081cbac5730`), Next.js `15.5.29` build (`34/34` targets), and bounded TLA+ TLC verification (`CompositionalMonitor.tla`, `MerkleTransparency.tla`). |
| **Verified via Mock or Synthetic Harness** | `RemoteWitnessClient` remote HTTP transport (unit-tested with `httpx.MockTransport`), live LLM fallback/provider probes (`integrations/llm_agent/runner.py`), 120-case synthetic fuzzer, AgentDojo/InjecAgent sample suite, and 8 synthetic Arena scenarios (`trust_domain_independent = False` for co-located file/DB witnesses). |
| **Deployment-Dependent / Postponed** | Production cloud deployment (Render + Neon PostgreSQL + Vercel) is configuration-ready ([`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md), [`render.yaml`](render.yaml)) but intentionally postponed — live remote PostgreSQL multi-worker concurrency and an externally hosted witness node have not been provisioned or tested in production. |
| **Known Advisories & Future Work** | • `next@15.5.29` internally bundles `postcss@8.4.31` (flagged by `npm audit` for `GHSA-qx2v-qp2m-jg93`, `GHSA-6g55-p6wh-862q`, `GHSA-fxqj-rqcc-2cmp`, `GHSA-r28c-9q8g-f849` during CSS build; untrusted runtime CSS is not processed; clearing requires breaking upgrade to Next.js `16.x`).<br>• Future roadmap: Next.js 16 migration, `HttpOnly` cookie session exchange (replacing `localStorage`), PostgreSQL multi-worker advisory locking, independent remote witness deployment, and third-party security audit. |

---

## Contributing & Security Reporting

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for branch workflow, security boundaries, and pre-PR verification commands.
- **Vulnerability Disclosure:** Do **not** open public issues for security vulnerabilities. Report privately via **GitHub Security Advisories** as described in [SECURITY.md](SECURITY.md).
- **License:** Licensed under the **Apache License, Version 2.0** (`SPDX-License-Identifier: Apache-2.0`), Copyright 2026 Shaman Sharma. See [LICENSE](LICENSE).

---

## Author & Project Ownership

**Created and maintained by Shaman Sharma.**

- **GitHub:** [https://github.com/shaman280306](https://github.com/shaman280306)
- **Repository:** [https://github.com/shaman280306/aegismesh](https://github.com/shaman280306/aegismesh)

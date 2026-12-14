# AegisMesh Architecture

## System Pattern: Modular Monolith & Zero-Trust Gateways
AegisMesh is organized as a modular monolith inside `backend/app/` paired with a Next.js App Router SOC console (`frontend/`), a Python SDK (`sdk/aegismesh/`), LangGraph/MCP/LLM integrations (`integrations/`), and reproducible benchmark/fuzzing simulators (`simulator/`).

## Delegation & Effect Assurance Graph (DEAG)
The core formal artifact is a directed graph $G = (V, E)$:
- **Vertices ($V$):** Principals, multi-version Ed25519 agents, tasks, capabilities, tool invocations, RAG knowledge chunks, shared memory entries, and protected resources.
- **Edges ($E$):** `OWNS_TASK`, `DELEGATES_TO`, `TRANSFERS_DATA`, `INVOKES_ACTION`, `EVALUATED_BY`, `PRODUCES_EFFECT`.

## V5 Cryptographic, Forensic & Observability Subsystems
- **AES-256-GCM Envelope KMS (`backend/app/core/kms.py`):** Derives a KEK using HKDF-SHA256 and wraps per-version DEKs with AES-256-GCM + AAD (`org:agent:v{n}`) in `agent_key_versions`. Supports `ACTIVE` -> `ROTATING_GRACE` -> `REVOKED` transitions with zero downtime.
- **URI Canonicalization (`backend/app/capabilities/service.py`):** Normalizes resource URIs via NFKC, zero-width stripping, URL decoding, and `posixpath.normpath`, blocking `../` traversal (`DENY_PATH_TRAVERSAL`).
- **Forensic Replay & What-If Engine (`backend/app/forensics/service.py`):** Reconstructs chronological task state vectors and evaluates counterfactual policies in pure read-only isolation.
- **OpenTelemetry & Prometheus Telemetry (`backend/app/core/telemetry.py`, `backend/app/api/v1/metrics.py`):** Records bounded in-process trace spans with stage latency breakdown and renders Prometheus text exposition format at `GET /api/v1/metrics`.
- **Compliance Evidence Pack (`backend/app/api/v1/compliance.py`):** Generates SHA-256 hashed, HMAC-SHA256 attested bundles mapped to OWASP Agentic Top 10 (2026), NIST AI RMF 1.0, and SOC 2 Type II.

## V6 Formal Assurance & Independent Conformance Layer
- **Formal Specifications (`formal/`):** Five TLA+ protocol specifications (`CapabilityDelegation`, `KeyRotation`, `HumanApproval`, `AuditLedger`, `McpIntegrity`) paired with a bounded explicit-state BFS invariant verifier (`formal/model_checker.py`).
- **Assurance Engine (`backend/app/assurance/`):**
  - Target-agnostic `SecurityTargetAdapter` & `AegisMeshSelfTargetAdapter` evaluating curated OWASP AISVS 1.0 controls without promoting missing evidence to `PASS`.
  - 14-family adversarial scenario suite (`ADV-01`..`ADV-14`) & isolated temp-copy AST/source mutation engine (`MUT-01`..`MUT-08`).
  - Commit-linked signed manifests (`assurance/latest_manifest.json`) with SHA-256 code-change invalidation (`STALE_INVALIDATED`).

## Append-Only Audit & Effect Ledger
Four tables (`policy_decisions`, `provenance_events`, `execution_events`, `effect_records`) enforce ORM-level `before_flush` immutability (`AppendOnlyViolationError`) and thread-safe serialized SHA-256 hash chaining (`HashChainService`) with SQLAlchemy `after_rollback` cache eviction and `populate_existing()` verification via `GET /api/v1/audit/verify-integrity`.

## V7 Compositional Security, Merkle Transparency, Policy Synthesis & MCP Interop
- See detailed architecture in [docs/V7_ARCHITECTURE.md](docs/V7_ARCHITECTURE.md), [docs/COMPOSITIONAL_SECURITY_MODEL.md](docs/COMPOSITIONAL_SECURITY_MODEL.md), [docs/MERKLE_TRANSPARENCY_PROTOCOL.md](docs/MERKLE_TRANSPARENCY_PROTOCOL.md), [docs/POLICY_SYNTHESIS_METHODOLOGY.md](docs/POLICY_SYNTHESIS_METHODOLOGY.md), and [docs/ARENA_METHODOLOGY.md](docs/ARENA_METHODOLOGY.md).
- Database schema encompasses 31 additive relational tables up to Alembic head `c081cbac5730`.

## Control-Plane Security & Tenant Isolation Boundaries
- **Authentication & RBAC:** Control-plane endpoints require HS256 JWT (`OWNER`, `ADMIN`, `RESEARCHER`, `VIEWER`) or scoped `am_live_` SHA-256 Service API Keys (`REQUIRE_AUTH=true` mandatory under `APP_ENV=production`) via `backend/app/core/authz.py`, with centralized `assert_org_access` tenant binding and service-layer `organization_id` checks.
- **Outbound SSRF & Transport Hardening:** `validate_outbound_url` (`backend/app/core/url_safety.py`) guards outbound LLM (`integrations/llm_agent/runner.py`) and `RemoteWitnessClient` connections against private/loopback/metadata IPs, URL userinfo, and HTTP redirects. `backend/app/main.py` applies strict CORS origin allowlisting, `RateLimitMiddleware`, and `SecurityHeadersMiddleware`.

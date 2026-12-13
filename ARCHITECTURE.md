# AegisMesh Architecture

## System Pattern: Modular Monolith & Zero-Trust Gateways
AegisMesh is organized as a modular monolith inside `backend/app/` paired with a Next.js App Router SOC console (`frontend/`), a Python SDK (`sdk/aegismesh/`), LangGraph/MCP/LLM integrations (`integrations/`), and a reproducible benchmark simulator (`simulator/`).

## Delegation & Effect Assurance Graph (DEAG)
The core formal artifact is a directed graph $G = (V, E)$:
- **Vertices ($V$):** Principals, registered Ed25519 agents, tasks, capabilities, tool invocations, RAG knowledge chunks, shared memory entries, and protected resources.
- **Edges ($E$):** `OWNS_TASK`, `DELEGATES_TO`, `TRANSFERS_DATA`, `INVOKES_ACTION`, `EVALUATED_BY`, `PRODUCES_EFFECT`.

## Five Capability Attenuation Invariants
For any child capability $C_{\text{child}}$ derived from $C_{\text{parent}}$:
1. **Signature & Identity Integrity:** Valid Ed25519 signature and `ACTIVE` same-organization agents.
2. **Task Binding:** $C_{\text{child}}.\text{task\_id} = C_{\text{parent}}.\text{task\_id}$.
3. **Action Subset:** $C_{\text{child}}.\mathcal{A}_{\text{actions}} \subseteq C_{\text{parent}}.\mathcal{A}_{\text{actions}}$.
4. **Resource Sub-Scope:** Every pattern in $C_{\text{child}}.\mathcal{R}_{\text{resources}}$ is strictly covered by a pattern in $C_{\text{parent}}.\mathcal{R}_{\text{resources}}$ without path traversal (`..`).
5. **Temporal & Replay Bounds:** $C_{\text{child}}.\tau_{\text{exp}} \le C_{\text{parent}}.\tau_{\text{exp}}$, unexpired, and nonce unconsumed in both in-memory TTL cache and `consumed_nonces`.

## V4 Zero-Trust Subsystems
- **Scoped Service API Key Vault (`backend/app/organizations/api_keys.py`):** Stores only SHA-256 digests + 8-char prefixes (`am_live_...`), enforcing granular endpoint scopes (`X-Aegis-API-Key`).
- **Secure RAG Provenance Firewall (`backend/app/rag/service.py`):** CPU-native TF-IDF retrieval over chunked documents that binds the lowest retrieved chunk trust tier into the task's DEAG lineage (`TAINTED_INJECTION` / `UNTRUSTED_EXTERNAL` / `VERIFIED_INTERNAL`).
- **A2A Mutual-Auth Bus & Memory Guard (`backend/app/a2a/service.py`):** Enforces Ed25519 envelope signatures, strictly increasing per-task/sender `seq_num`, and provenance-gated shared memory writes (`DENY_TAINTED_MEMORY_WRITE`).
- **Real-Time SSE Telemetry (`backend/app/api/v1/stream.py`):** Pushes incremental decisions, alerts, effects, and OWASP `ASI01`–`ASI06` posture updates over `text/event-stream`.

## Append-Only Audit & Effect Ledger
Four tables (`policy_decisions`, `provenance_events`, `execution_events`, `effect_records`) enforce ORM-level `before_flush` immutability (`AppendOnlyViolationError`) and serialized SHA-256 hash chaining (`HashChainService`) verified on demand via `GET /api/v1/audit/verify-integrity`.

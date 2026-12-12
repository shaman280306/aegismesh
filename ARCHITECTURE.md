# AegisMesh Architecture

## System Pattern: Modular Monolith
AegisMesh is organized as a modular monolith inside `backend/app/` with clear domain boundaries, paired with a Next.js App Router control plane (`frontend/`), a Python SDK (`sdk/aegismesh/`), LangGraph middleware (`integrations/langgraph/`), and a deterministic multi-agent simulator (`simulator/`).

## Delegation & Effect Assurance Graph (DEAG)
The core formal artifact is a directed graph $G = (V, E)$:
- **Vertices ($V$):** Human task principals, registered Ed25519 agents, tasks, capabilities, tool invocations, and protected resources.
- **Edges ($E$):** `OWNS_TASK`, `DELEGATES_TO`, `TRANSFERS_DATA`, `INVOKES_ACTION`, `EVALUATED_BY`, `PRODUCES_EFFECT`.

## Five Capability Attenuation Invariants
For any child capability $C_{\text{child}}$ derived from $C_{\text{parent}}$:
1. **Signature & Identity Integrity:** Valid Ed25519 signature and `ACTIVE` same-organization agents.
2. **Task Binding:** $C_{\text{child}}.\text{task\_id} = C_{\text{parent}}.\text{task\_id}$.
3. **Action Subset:** $C_{\text{child}}.\mathcal{A}_{\text{actions}} \subseteq C_{\text{parent}}.\mathcal{A}_{\text{actions}}$.
4. **Resource Sub-Scope:** Every pattern in $C_{\text{child}}.\mathcal{R}_{\text{resources}}$ is strictly covered by a pattern in $C_{\text{parent}}.\mathcal{R}_{\text{resources}}$ without path traversal (`..`).
5. **Temporal & Replay Bounds:** $C_{\text{child}}.\tau_{\text{exp}} \le C_{\text{parent}}.\tau_{\text{exp}}$, unexpired, and nonce unconsumed in both in-memory TTL cache and `consumed_nonces`.

## Append-Only Audit & Effect Ledger
Four tables (`policy_decisions`, `provenance_events`, `execution_events`, `effect_records`) enforce:
- ORM-level `before_flush` hook rejecting `UPDATE` and `DELETE` (`AppendOnlyViolationError`).
- Serialized SHA-256 hash chaining (`HashChainService`) seeded at `GENESIS_0000000000000000`.
- On-demand full chain verification via `GET /api/v1/audit/verify-integrity`.

## Separation of Deterministic Control & Probabilistic ML
`PolicyEngine` makes 100% deterministic, fail-closed access decisions. `BehavioralAnomalyService` (`IsolationForest` / `RandomForestClassifier`) operates strictly asynchronously/advisory to score task-agent behavioral windows and prioritize `SecurityAlert` triage.

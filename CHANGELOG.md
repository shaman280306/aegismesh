# Changelog

## 0.2.0 (V2 — MNC-Grade Architectural Hardening)
- **Obsidian, Tungsten & Amber-Gold UI Overhaul:** Institutional dark-first palette (`#070709` / `#0E0F13` / `#F59E0B`), `Inter` + `JetBrains Mono` typography, `Ctrl+K` Command Palette, and slide-over `ProofInspectorDrawer`.
- **MCP JSON-RPC 2.0 Security Proxy & Rug-Pull Defense:** Added `mcp_tool_manifests` table, canonical SHA-256 descriptor pinning, `/api/v1/mcp/rpc`, `integrations/mcp/proxy.py`, and `/mcp` Gateway Inspector UI.
- **HITL Approval & Signed Override Workflow:** Added `approval_requests` table, `/api/v1/approvals` + `/resolve`, signed `HUMAN_APPROVED` provenance overrides, live Topbar pending counter, and `/approvals` Queue UI.
- **250-Trial Statistical Benchmark & Ablation Engine:** Expanded to 8 attack/utility families, 5 baselines + 3 component ablations (`ABLATION_NO_PROVENANCE`, `ABLATION_NO_ATTENUATION`, `ABLATION_NO_EFFECT_VERIFY`), 95% confidence intervals, P50/P95/P99 latency, and CSV/LaTeX (`booktabs`) export endpoints.
- **JWT Authentication, RBAC & Rate Limiting:** Added `/api/v1/auth/register`, `/login`, `/demo-session`, role enforcement (`OWNER`, `ADMIN`, `RESEARCHER`, `VIEWER`), and `TokenBucketRateLimiter` middleware.

## 0.1.0 — Initial Release (V1)
- Modular monolith FastAPI Control Plane with 15 core relational tables and Alembic migrations.
- Ed25519 identity registry, 5-invariant capability attenuation, and persistent `consumed_nonces` replay guard.
- Deterministic DEAG provenance taint tracking and fail-closed `PolicyEngine`.
- Append-only SHA-256 hash-chained audit ledger and `SandboxStore` before/after state effect verification.
- 4-agent controlled demonstration scenarios, 5-baseline benchmark runner, and CPU Isolation Forest / Random Forest anomaly pipeline.
- Python SDK (`sdk/aegismesh`) and LangGraph middleware (`integrations/langgraph`).
- Dark-first Next.js Security Control Plane and interactive `@xyflow/react` DEAG graph visualizer.

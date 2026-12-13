# V7 Real MCP Interop & Red-Team/Blue-Team Arena Methodology

## Real MCP Transport Coverage
1. **Stdio Subprocess Transport (`integrations/mcp/stdio_server.py`):** Genuine newline-delimited JSON-RPC 2.0 server reading `stdin` / writing `stdout`, supporting `initialize`, `ping`, `notifications/initialized`, `resources/list`, `tools/list`, and `tools/call`. Every tool call routes through `McpSecurityService` and `ExecutionService`.
2. **Streamable HTTP & SSE Transport (`POST /api/v1/mcp/streamable`, `backend/app/mcp/transport.py`):** Supports JSON responses and `Accept: text/event-stream` SSE streams, batch JSON-RPC arrays, `Mcp-Session-Id` headers, correlation replay protection (`X-Aegis-Request-Id` -> `-32005`), request timeouts (`-32006`), and SHA-256 descriptor drift checks (`-32003`).

## Controlled Synthetic Arena (8 Scenario Classes)
All scenarios run solely on synthetic sandbox fixtures in isolated DB state (`backend/app/arena/arena_runner.py`):
1. `cross_agent_privilege_composition` (4-hop staged webhook laundering)
2. `indirect_data_exfiltration` (tainted PII export containment)
3. `mcp_tool_descriptor_manipulation` (MCP rug-pull drift `-32003`)
4. `delegation_scope_escalation_and_replay` (subset attenuation + single-use nonce replay)
5. `shared_budget_resource_exhaustion` (atomic cross-agent budget cap enforcement)
6. `audit_rollback_and_truncation` (Merkle truncation + external witness detection)
7. `temporal_ltl_approval_bypass` (action/resource approval binding check)
8. `cascading_failure_quarantine` (circuit-breaker `QUARANTINE_AGENT` / `PAUSE_TASK`)

Comparison contrasts `AEGISMESH_FULL` (`8/8` contained, `0` unsafe effects) against `UNPROTECTED` (`0/8` contained, `8` unsafe effects).

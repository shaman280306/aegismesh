# Security Policy & Threat Controls

## Fail-Closed Design Principles
- **Default Deny:** Missing capabilities, unknown entities, expired tokens, invalid signatures, or cross-tenant IDs always resolve to `DENY`.
- **No LLM Self-Authorization:** Upstream agent outputs and LLM summaries never grant tool permissions.
- **Taint Propagation:** Any `TAINTED_INJECTION` ancestor edge in a task blocks mutating/exfiltrating actions (`write`, `update`, `delete`, `send_external`, `export`) unless an explicit `HUMAN_APPROVED` provenance edge bound to the exact `(action, resource)` hash exists.
- **Persistent Replay Protection:** Consumed capability nonces persist in the `consumed_nonces` table across server restarts.
- **Tenant Isolation:** Every entity query validates `organization_id` ownership and raises `TenantIsolationError` (HTTP 403) on mismatch.

## Key & Secret Handling
- Never commit `.env`, `*.pem`, `*.key`, or `backend/runtime_keys/`.
- Local development uses ephemeral Ed25519 keys generated under `AEGIS_KEY_DIR` (gitignored).

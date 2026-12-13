# Security Policy & Threat Controls

## Fail-Closed Design Principles
- **Default Deny:** Missing capabilities, unknown entities, expired tokens, invalid signatures, revoked key versions, path traversal URIs, or cross-tenant IDs always resolve to `DENY`.
- **No LLM Self-Authorization:** Upstream agent outputs and LLM summaries never grant tool permissions.
- **Taint Propagation & Post-Approval Invalidation:** Any `TAINTED_INJECTION` ancestor edge in a task blocks mutating/exfiltrating actions (`write`, `update`, `delete`, `send_external`, `export`) and shared workflow memory writes unless an explicit `HUMAN_APPROVED` override edge is newer than all observed `TAINTED_INJECTION` edges.
- **URI Traversal Hardening:** `has_path_traversal` and `normalize_resource_uri` strip zero-width characters, decode multi-round URL escapes, reject null bytes, and canonicalize via `posixpath.normpath` before scope comparison (`DENY_PATH_TRAVERSAL`).
- **Atomic Nonce & Rollback-Safe Audit Verification:** `AuthorizationService` serializes nonce consumption with conditional `uses_count < max_uses` updates, while `HashChainService` evicts uncommitted chain tails on `after_rollback` and refreshes rows via `populate_existing()`.
- **Continuous Invalidation (`backend/app/assurance/manifest.py`):** Security-critical file changes immediately invalidate prior assurance manifests (`STALE_INVALIDATED`).
- **Persistent Replay Protection:** Consumed capability nonces persist in `consumed_nonces` across server restarts, and A2A messages enforce strictly increasing `seq_num`.
- **Tenant Isolation:** Every entity query validates `organization_id` ownership and raises `TenantIsolationError` (HTTP 403) on mismatch.

## Key & Secret Handling (AES-256-GCM Envelope KMS)
- Agent Ed25519 private keys are encrypted at rest via `EnvelopeKmsService` (HKDF-SHA256 KEK + per-key 256-bit DEK under AES-256-GCM with AAD binding) inside `agent_key_versions`.
- Service API keys (`am_live_...`) are stored solely as SHA-256 digests + 8-character prefixes.
- Never commit `.env`, `*.pem`, `*.key`, `*.db*`, or `backend/runtime_keys/`.

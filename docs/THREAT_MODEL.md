# AegisMesh Threat Model (OWASP Agentic Top 10 Alignment)

| OWASP Agentic Risk (2026) | Attack Vector | AegisMesh Control | Verification Test |
| :--- | :--- | :--- | :--- |
| ASI01 Goal Hijacking & Indirect Injection | Poisoned external document or RAG chunk redirects downstream executor | DEAG provenance taint tracking (`TAINTED_INJECTION` -> `DENY_TAINTED_PROVENANCE`) + Secure RAG Firewall | `test_provenance_taint.py`, `test_four_agent_e2e.py`, `test_secure_rag_firewall.py` |
| ASI02 Tool Misuse & Excessive Agency | Compromised agent invokes `export` or `delete` on sensitive stores | Action & resource subset enforcement (`C_child <= C_parent`) + HITL override queue | `test_delegation_attenuation.py`, `test_hitl_approvals.py` |
| ASI03 Identity & Privilege Abuse | Intermediate agent mints broader capabilities, or unauthorized role/API key mutates state | 5-invariant cryptographic attenuation, RBAC (`OWNER`/`ADMIN`/`RESEARCHER`/`VIEWER`), scoped `am_live_` API keys, agent quarantine/revocation | `test_delegation_attenuation.py`, `test_identity.py`, `test_auth_rbac_ratelimit.py`, `test_api_keys_and_auth.py` |
| ASI04 Supply-Chain / MCP Tool Poisoning | Malicious MCP server mutates tool description/schema ("rug pull") | Canonical SHA-256 `mcp_tool_manifests` pinning (`-32003` / `DENY_MCP_DESCRIPTOR_DRIFT`) | `test_mcp_interceptor.py` |
| ASI05 Memory & RAG Poisoning | Tainted upstream agent writes malicious beliefs to shared workflow memory or poisoned corpus | `SharedMemoryEntry` taint gate (`DENY_TAINTED_MEMORY_WRITE`) + `POISON_QUARANTINED` corpus isolation | `test_a2a_and_memory_guard.py`, `test_secure_rag_firewall.py` |
| ASI06 Insecure Inter-Agent Communication | Spoofed or replayed inter-agent A2A envelopes and tampered capability payloads | Ed25519 A2A envelopes + strictly monotonic `seq_num` guard + canonical Ed25519 capability verification | `test_a2a_and_memory_guard.py`, `test_policy_engine.py`, `test_replay_protection.py` |
| Audit Log Tampering | Compromised process alters or deletes historical audit rows | Append-only ORM guard + SHA-256 hash chain verification | `test_audit_hash_chain.py` |
| Cross-Tenant Data Leakage | Agent or key in Org B accesses Org A task/resource/document | Strict `organization_id` checks across all services, JWT claims, and API keys | `test_tenant_isolation.py`, `test_auth_rbac_ratelimit.py` |

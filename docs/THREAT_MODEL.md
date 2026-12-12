# AegisMesh Threat Model (OWASP Agentic Top 10 Alignment)

| OWASP Agentic Risk (2026) | Attack Vector | AegisMesh Control | Verification Test |
| :--- | :--- | :--- | :--- |
| Goal Hijacking & Indirect Prompt Injection | Poisoned external document redirects downstream executor | DEAG provenance taint tracking (`TAINTED_INJECTION` -> `DENY_TAINTED_PROVENANCE`) | `test_provenance_taint.py`, `test_four_agent_e2e.py` |
| Tool Misuse & Excessive Agency | Compromised agent invokes `export` or `delete` on sensitive stores | Action & resource subset enforcement (`C_child <= C_parent`) | `test_delegation_attenuation.py` |
| Identity & Privilege Abuse | Intermediate agent mints broader capabilities than held | 5-invariant cryptographic attenuation & `REJECTED` audit logging | `test_delegation_attenuation.py`, `test_identity.py` |
| Insecure Inter-Agent Communication | Tampering with capability scope or payload in transit | Canonical JSON Ed25519 signature verification | `test_policy_engine.py` |
| Replay & Session Hijacking | Re-submitting an intercepted single-use capability token | `consumed_nonces` table + in-process TTL guard | `test_replay_protection.py` |
| Cross-Tenant Data Leakage | Agent in Org B queries or executes on Org A task/resource | Strict `organization_id` checks in every service & evaluator | `test_tenant_isolation.py` |
| Audit Log Tampering | Compromised process alters or deletes historical audit rows | Append-only ORM guard + SHA-256 hash chain verification | `test_audit_hash_chain.py` |

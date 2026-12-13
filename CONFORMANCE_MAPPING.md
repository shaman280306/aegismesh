# Conformance Mapping (`CONFORMANCE_MAPPING.md`)

Version: `aegismesh-aisvs-map-v1.0` | Reference: **OWASP AISVS 1.0 (Curated Self-Assessment Reference)**

> **Important Disclaimer:** AegisMesh V6 provides an independent-interface self-evaluation adapter (`AegisMeshSelfTargetAdapter`) referencing OWASP AISVS 1.0 concepts. It does **not** claim official OWASP certification or third-party product parity.

| Control ID | Requirement Summary | Subsystem | Verification Method | Limitations |
| --- | --- | --- | --- | --- |
| `AISVS-C1.1` | Least-privilege capability attenuation & path canonicalization | `capabilities`, `delegation` | Formal BFS + `PROP-01/02` + unit tests | Formal bounded to `MaxDepth=2`, `6,760` states |
| `AISVS-C2.1` | Provenance taint blocking & post-approval taint rejection | `provenance`, `policies`, `approvals` | Formal BFS + `REG-01` + `PROP-06` | Assumes tool edges label external ingestion honestly |
| `AISVS-C3.1` | Envelope KMS (`AES-256-GCM`) & single-active key rotation | `identity`, `core/kms.py` | Formal BFS + `PROP-05` + rotation tests | Software KEK via `AEGIS_SECRET_KEY`; no PKCS#11 HSM |
| `AISVS-C4.1` | Tamper-evident hash-chained ledger with rollback safety | `audit`, `effects` | Formal BFS + `PROP-07` + `REG-02` | External checkpoint needed against DB tail truncation |
| `AISVS-C5.1` | Canonical MCP tool descriptor SHA-256 pinning | `mcp` | Formal BFS + `PROP-08` + `ADV-07` | Live drift check requires `live_descriptor` / `tools/list` |
| `AISVS-C6.1` | RAG provenance firewall & shared memory taint guard | `rag`, `a2a` | Assurance manifest + integration tests | Marked `INCONCLUSIVE` if current commit manifest absent |
| `AISVS-C8.4` | Multi-node distributed consensus nonce lock | `clustering` | Multi-host cluster test | `NOT_TESTED` on single-worker SQLite local setup |
| `AISVS-C9.2` | Dedicated Hardware HSM (`FIPS 140-3 Level 3`) | `hsm` | Hardware attestation | `NOT_APPLICABLE` on CPU software host |

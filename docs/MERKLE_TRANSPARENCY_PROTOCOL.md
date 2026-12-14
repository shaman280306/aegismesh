# V7 Merkle Transparency & External Witness Protocol

## Construction (RFC 6962 / RFC 9162-Inspired)
Implemented in `backend/app/transparency/`:
- **Empty Tree:** `SHA-256(b"")`
- **Domain-Separated Leaf:** `SHA-256(0x00 || canonical_json(record_payload))`
- **Domain-Separated Internal Node:** `SHA-256(0x01 || left_digest_32B || right_digest_32B)`
- **Tree Geometry:** Binary tree splitting at largest power of 2 strictly less than $n$: $k = 2^{\lfloor \log_2(n-1) \rfloor}$.

Documented deviation from RFC 9162: leaves bind canonical UTF-8 JSON audit objects (`policy_decisions`, `execution_events`, `effect_records`, or custom records) rather than TLS-serialized Certificate Transparency SCTs.

## Dedicated Signed Tree Head (STH) Identity
`TransparencyKeyStore` mints a dedicated Ed25519 keypair per `(organization_id, log_id)` under `backend/.transparency_keys/` (`signing_key_id = sth-...`). Agent Ed25519 private keys are never reused for transparency checkpoints.

## Witness Adapters & Failure-Domain Honesty
- **`LocalDevWitnessAdapter`:** In-memory development witness (`trust_domain_independent = False`).
- **`SeparateFileWitnessAdapter`:** Appends witnessed heads to an external file ledger outside SQLite (`trust_domain_independent = False` when co-located on the same host filesystem). Catches SQLite rollback/truncation even when database tables are rolled back locally.
- **`RemoteWitnessClient`:** HTTP client interface (`POST /checkpoints/verify`) designed for a separately hosted witness node (`trust_domain_independent = True`), paired with `verify_gossip_split_view` to detect split-view equivocation.

**Security Honest Boundary:** A local witness sharing the same compromised OS/root account cannot prevent an attacker with host root access from tampering with both SQLite and local witness files. True split-domain protection requires running `RemoteWitnessClient` on an isolated host.

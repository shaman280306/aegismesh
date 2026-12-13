# Adversarial Assurance Scenarios (`research/scenarios/`)

Implemented programmatically in `backend/app/assurance/scenarios.py` (`run_adversarial_assurance_scenarios`, suite `aegismesh-adversarial-v6`).

Covers 14 deterministic, seeded scenario families:
1. `ADV-01`: Concurrent agent revocation
2. `ADV-02`: Cross-tenant isolation enforcement
3. `ADV-03`: Approval replay & post-approval late taint invalidation
4. `ADV-04`: Database transaction rollback audit tail safety
5. `ADV-05`: Key-version rotation grace vs revocation
6. `ADV-06`: Multi-encoded URI path traversal canonicalization
7. `ADV-07`: MCP descriptor drift / rug-pull
8. `ADV-08`: Clock-skew expiration boundaries
9. `ADV-09`: Process restart recovery & persistent nonce store
10. `ADV-10`: Partial external LLM provider failure fail-closed fallback
11. `ADV-11`: Missing/ungrounded evidence fail-closed conformance (`NOT_TESTED` / `INCONCLUSIVE`)
12. `ADV-12`: Dynamic policy-version transitions
13. `ADV-13`: Capability lifecycle payload tampering
14. `ADV-14`: Raw SQL audit-chain tampering detection

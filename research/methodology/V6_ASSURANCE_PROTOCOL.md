# V6 Assurance Research Methodology Protocol

## Research Question
> *Can machine-checkable security invariants combined with independent, mutation-tested conformance evaluation improve the detection of security regressions in capability-based multi-agent execution systems?*

This is evaluated strictly as an empirical research hypothesis rather than an assumed theorem or third-party certification.

## Experimental Regimes Compared
1. **`V5_STANDARD_REGRESSION`**: Pre-V6 unit and scenario integration test subset.
2. **`V6_FORMAL_INVARIANTS`**: Bounded explicit-state BFS invariant verification across 5 TLA+-aligned specifications (`CapabilityDelegation`, `KeyRotation`, `HumanApproval`, `AuditLedger`, `McpIntegrity`).
3. **`V6_PROPERTY_AND_ADVERSARIAL`**: Deterministic Hypothesis property/stateful tests (`PROP-01..10`) paired with 14-family adversarial scenario harness (`ADV-01..14`).
4. **`V6_MUTATION_TESTING`**: Isolated temp-copy source mutation suite injecting 8 concrete security bypasses (`MUT-01..08`) and measuring pytest kill rate.
5. **`V6_FULL_ASSURANCE_GATES`**: Combined formal + property + adversarial + mutation + OWASP AISVS 1.0 conformance + SHA-256 manifest invalidation.

## Seeded Defect Taxonomy
Six concrete failure modes discovered during V5 audit and bounded formal modeling (`DEF-01` .. `DEF-06`) serve as known ground truth to measure detection sensitivity per regime without fabricating external product comparisons.

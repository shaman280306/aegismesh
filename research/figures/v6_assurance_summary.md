# AegisMesh V6 Empirical Assurance Evaluation Summary
- **Generated (UTC):** `2026-12-13T11:50:46.274172+00:00`
- **Trials:** `5` | **Base Seed:** `42`
- **Research Question:** Can machine-checkable security invariants combined with independent, mutation-tested conformance evaluation improve the detection of security regressions in capability-based multi-agent execution systems?

| Regime | Mean Time (ms) | Defects Caught (/6) | Summary |
| --- | ---: | ---: | --- |
| V5 Standard Subset | 10728.74 | 1/6 | Baseline unit subset |
| V6 Formal BFS | 1683.07 (±111.17) | 3/6 | 9079 states / 24557 transitions |
| V6 Adversarial 14-Family | 3798.14 (±172.98) | 5/6 | Containment rate 1.0000 |
| V6 Mutation Suite | 70526.64 | — | 7/8 killed |
| V6 Full Assurance Conformance | 6.15 | 6/6 | Completeness 0.8571 ({'PASS': 6, 'FAIL': 0, 'NOT_TESTED': 1, 'NOT_APPLICABLE': 1, 'INCONCLUSIVE': 0}) |

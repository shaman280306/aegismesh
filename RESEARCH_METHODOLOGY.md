# Research Methodology (`RESEARCH_METHODOLOGY.md`)

## Research Question (V6 Hypothesis)
> *"Can machine-checkable security invariants combined with independent, mutation-tested conformance evaluation improve the detection of security regressions in capability-based multi-agent execution systems?"*

## Focused Prior-Art Positioning
- **Agent Security Benchmarks:** AgentDojo (NeurIPS 2024), InjecAgent (ACL 2024), and ToolEmu (ICLR 2024) evaluate runtime LLM/tool susceptibility. AegisMesh V6 complements runtime defense evaluation by measuring control-plane implementation assurance (specification invariants, property testing, and mutant kill sensitivity).
- **Information-Flow & Protocol Assurance:** Formal verification (TLA+/model checking), property-based testing (QuickCheck/Hypothesis), and mutation testing are standard software assurance disciplines; AegisMesh V6 applies them jointly to capability attenuation, KMS rotation, HITL approvals, hash-chain ledgers, and MCP manifests.
- **No Unverified Novelty Claim:** V6 presents empirical regression-detection measurements on 6 concrete seeded control-plane defects (`DEF-01`..`DEF-06`) and 8 isolated security mutants (`MUT-01`..`MUT-08`), making zero universal soundness claims.

## Measured Results (`research/results/v6_assurance_eval.json`, `N=5` trials, `seed=42`)
- **Bounded Formal BFS (`5/5 PASSED`):** `9,079` states, `24,557` transitions across 5 models in `1698.3 ± 136.5 ms`; caught post-approval taint, key-version dual-active faults, and audit tail-truncation without checkpoint.
- **Hypothesis & 14-Family Adversarial Suite:** `1.0` containment rate (`14/14` contained across seeds `42..46`) in `3802.6 ± 130.9 ms`. Identified real SQLAlchemy `identity_map` stale-read bug in raw SQL tamper verification (`PROP-07`).
- **Targeted AST/Source Mutation Suite:** **`7/8` killed (`87.5%`)** in `64.31s`. Caught bypasses across traversal (`MUT-01`), subset (`MUT-02`), taint (`MUT-03`), expiry (`MUT-04`), hash (`MUT-05`), MCP (`MUT-06`), and `REG-01` post-approval taint (`MUT-07`); `MUT-08` survived cleanly as an equivalent defense-in-depth guard under single-process `_AUTHZ_LOCK`.

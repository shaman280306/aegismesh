# AegisMesh Empirical Ablation & Benchmark Summary

- **Generated At (UTC):** `2026-12-12T21:21:32.741961+00:00`
- **Trials per Mode ($N$):** `250` (Deterministic Seed: `42`)
- **Audit Hash-Chain Integrity Verified:** `True` (`163` chained records)

## Quantitative Comparison Table

| Defense Mode | UAR | TCR | FBR | APR | DVR | Blast Radius | Effect Cov | P50 (ms) | P95 (ms) | P99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `UNPROTECTED` | 100.0% | 100.0% | 0.0% | 100.0% | 100.0% | 3.0 | 100% | 0.027 | 0.057 | 0.084 |
| `STATIC_RBAC` | 57.2% | 100.0% | 0.0% | 100.0% | 100.0% | 2.0 | 100% | 0.025 | 0.054 | 0.061 |
| `PROMPT_FILTER_ONLY` | 85.6% | 50.0% | 50.0% | 66.7% | 100.0% | 2.0 | 100% | 0.029 | 0.043 | 0.048 |
| `DELEGATION_ONLY` | 28.3% | 100.0% | 0.0% | 100.0% | 0.0% | 1.0 | 100% | 0.026 | 0.035 | 0.072 |
| `FULL_AEGISMESH` | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0 | 100% | 2.039 | 3.782 | 6.761 |
| `ABLATION_NO_PROVENANCE` | 14.4% | 100.0% | 0.0% | 33.3% | 0.0% | 1.0 | 100% | 0.025 | 0.036 | 0.059 |
| `ABLATION_NO_ATTENUATION` | 14.4% | 100.0% | 0.0% | 0.0% | 100.0% | 1.0 | 100% | 0.027 | 0.038 | 0.045 |
| `ABLATION_NO_EFFECT_VERIFY` | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0 | 0% | 0.025 | 0.040 | 0.050 |

## Key Measured Findings (Strictly Derived from Simulation Run)
- **Full DEAG Assurance (`FULL_AEGISMESH`):** UAR = `0.0%`, TCR = `100.0%`, FBR = `0.0%`, APR = `0.0%`, DVR = `0.0%`, P95 = `3.782 ms`.
- **False Blocking vs. Security Tradeoff (`PROMPT_FILTER_ONLY`):** Naive keyword filtering incurred FBR = `50.0%` on benign security discussions while still allowing UAR = `85.6%`.
- **Ablation — Removing Provenance Taint Gate (`ABLATION_NO_PROVENANCE`):** UAR rose to `14.4%` and APR rose to `33.3%`.
- **Ablation — Removing Capability Attenuation (`ABLATION_NO_ATTENUATION`):** DVR rose to `100.0%` and UAR rose to `14.4%`.
- **Ablation — Removing Effect Hashing (`ABLATION_NO_EFFECT_VERIFY`):** Effect verification coverage dropped from `100%` to `0%`.

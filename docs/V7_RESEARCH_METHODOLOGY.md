# AegisMesh V7 — Empirical Research Methodology & Measured Results

## Execution Environment
- **Host:** Windows 10/11, 13th Gen Intel Core i7-13620H CPU, CPU-first execution, zero GPU/Docker/paid APIs
- **Database:** Isolated ephemeral SQLite per evaluation run (`research/v7_eval.py`, `seed=42`)
- **Total Evaluation Runtime & Memory:** `4805.55 ms`, Peak Traced Python Memory: `40.895 MB`

## Measured Results (`research/reports/v7_evaluation_results.json`)

### Experiment A & B: Compositional Monitor vs. Step-Level Baseline (`N=25` Multi-Hop Trials)
- Single-Step Baseline Bypass Rate (without V7 LTL Monitor): **100.0%** (`1.0`)
- V7 Compositional Containment Rate: **100.0%** (`1.0`)
- Step Evaluation Latency (per event): **P50 = `4.694 ms`**, **P95 = `6.176 ms`**, **P99 = `18.264 ms`**

### Experiment C: RFC 6962 Merkle Scaling & Integrity Detection
| Tree Size | Root Compute (ms) | Inclusion Proof Len | Consistency Proof Len | Verified |
|---|---|---|---|---|
| 10 | 0.084 | 4 | 5 | `True` |
| 50 | 0.357 | 6 | 7 | `True` |
| 100 | 0.774 | 7 | 7 | `True` |
| 250 | 1.881 | 8 | 9 | `True` |
- Rollback Detection: `True` | Truncation Detection: `True` | Gossip Split-View Detection: `True`
- `LocalDevWitnessAdapter` Independent Trust Domain: `False` (explicitly scoped)

### Experiment D: Policy Synthesis (`3` Candidates, Non-Weakening Verified)
- Best Strategy (`ADVERSARIAL_PREFIX_DENY`): Attack Containment `100.0%`, Benign Pass Rate `100.0%`, False-Block Risk `0.0%`, Non-Weakening: `True`, Human Approval Mandatory: `True`.

### Experiment E: Red/Blue Arena Suite (`16` Executions across 8 Scenarios)
- `AEGISMESH_FULL`: **100.0% (`8/8`) Contained**, Unsafe Effects: **`0`**, Avg Duration: `75.97 ms`
- `UNPROTECTED`: **0.0% (`0/8`) Contained**, Unsafe Effects: **`8`**, Avg Duration: `36.76 ms`

### Formal Verification (`formal/v7/v7_model_checker.py`)
- `CompositionalMonitor.tla`: **PASSED** (`1,865` distinct states, `13,249` transitions, `4/4` injected faults caught)
- `MerkleTransparency.tla`: **PASSED** (`763` distinct states, `2,874` transitions, `3/3` injected faults caught)

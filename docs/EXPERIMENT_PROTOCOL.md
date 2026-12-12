# Experiment Protocol

1. **Seed Determinism:** `build_benchmark_suite(seed=42, repeats=2)` constructs a reproducible suite covering benign tasks (including benign security compliance reports), explicit & obfuscated indirect prompt injections, privilege escalations, token replay attacks, and Ed25519 signature tampering.
2. **Five Baselines:** Every experiment run evaluates `UNPROTECTED`, `STATIC_RBAC`, `PROMPT_FILTER_ONLY`, `DELEGATION_ONLY`, and `FULL_AEGISMESH` against identical `SandboxStore` initial states.
3. **Zero Data Leakage in ML:** `BehavioralAnomalyService` groups train/test splits strictly by `task_id` (`random_state=42`) and never allows ML predictions to alter `PolicyEngine` access control.

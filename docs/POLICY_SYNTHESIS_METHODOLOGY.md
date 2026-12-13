# V7 Counterexample-Guided Least-Privilege Policy Synthesis Methodology

Implemented in `backend/app/policy_synthesis/`:

1. **Trace & Counterexample Collection (`trace_analyzer.py`):**
   - Aggregates historical `PolicyDecision` (`ALLOW`/`DENY`) logs, V7 `TemporalMonitorViolation` findings, fault-injection counterexamples from `formal/v7/`, and optional synthetic traces.
2. **Least-Privilege Extraction (`capability_constraints.py`):**
   - Derives per-role benign usage envelopes (`role_type`, allowed actions, resource URI prefixes) and extracts adversarial action-resource pairs.
3. **Strict Non-Weakening Synthesis (`scope_optimizer.py`):**
   - Generates three candidate strategies: `ADVERSARIAL_PREFIX_DENY`, `HITL_ESCALATION_GATE`, and `FULL_LEAST_PRIVILEGE`.
   - Enforces `is_strictly_non_weakening(base, candidate)`: any candidate attempting to disable taint blocking, drop mutating actions, remove approval gates, widen depth, or drop existing denies sets `weakens_security = True` and is **deterministically blocked** from activation.
4. **Empirical Validation (`counterexample_validator.py`):**
   - Evaluates each candidate on observed benign and adversarial trace sets to report exact `attack_containment_rate`, `benign_pass_rate`, `false_block_risk_score`, and `policy_coverage_score`.
5. **Mandatory Human Gate & Rollback (`policy_candidate.py`):**
   - Synthesis never mutates active policy automatically. Activation requires an explicit operator `OWNER`/`ADMIN` `POST /policy-synthesis/candidates/{id}/approve` call and records `rollback_policy_id` for one-click `POST .../rollback`.

**Limitations:** Metrics reflect the observed historical and test trace corpus; synthesized rules cannot claim zero false blocks on unseen benign workflows outside the observed envelope.

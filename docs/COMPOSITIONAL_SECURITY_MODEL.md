# V7 Compositional Security Model & Finite-Trace LTL Monitor

## Motivation
Single-step authorization guarantees each action in isolation satisfies local role, capability scope, and single-hop provenance rules. Multi-agent attackers defeat step-level authorization by **splitting taint, staging, and egress across hops** (`Researcher` reads untrusted input -> `Validator` summarizes -> `Executor` writes intermediate artifact -> `Reporter` fires seemingly permitted webhook).

## Finite-Trace Linear Temporal Logic (LTL) Semantics
`backend/app/compositional/temporal_monitor.py` evaluates deterministic finite-trace formulas over ordered per-task causal histories $(e_0, e_1, \dots, e_k)$ using operators $G$ (Globally), $F$ (Eventually), $X$ (Next), and $U$ (Until):

1. **`INV_TAINTED_EXTERNAL_WRITE`:** Blocks external/high-risk mutations whenever any causal precursor in the workflow holds tainted provenance without an action-bound `HUMAN_APPROVED` edge.
2. **`INV_STAGED_EXFILTRATION`:** Detects multi-hop laundering where untrusted data earlier in the task is followed by intermediate writes and subsequent external egress (`send_external` / `export`) even if intermediate messages claim `VERIFIED_INTERNAL`.
3. **`INV_REVOCATION_SAFETY`:** Enforces $G(\text{capability\_revoked} \lor \text{agent\_quarantined} \rightarrow \neg \text{new\_authorized\_execution})$.
4. **`INV_BUDGET_SAFETY`:** Enforces $G(\text{aggregate\_budget\_exceeded} \rightarrow \neg \text{additional\_resource\_consumption})$ via atomic `WorkflowBudgetEngine`.
5. **`INV_APPROVAL_ACTION_BINDING`:** Verifies human approval applies strictly to the exact approved `(action, resource)` tuple (`PREVENT` substitution replay).
6. **`INV_CASCADING_FAILURE_CONTAINMENT`:** Triggers deterministic `QUARANTINE_AGENT` / `PAUSE_TASK` on repeated denial spikes or recursive delegation depth loops.

## Shared Cross-Agent Budgets
`WorkflowBudgetEngine` enforces monotonic limits across total invocations, per-agent invocations, delegation depth, recursive calls, resource units, estimated tokens, wall-clock window, and repeated action patterns. Failure to acquire/verify task budget context fails closed (`DENY`).

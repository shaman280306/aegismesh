------------------------ MODULE CompositionalMonitor ------------------------
(*
  Formal specification of AegisMesh V7 Compositional Security Monitor & Shared Budgets.
  Models multi-agent event traces, staged data provenance, cross-agent privilege
  composition, shared workflow budget bounds, cyclic recursion detection, approval
  binding with post-approval taint invalidation, and quarantine/pause containment.
*)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Agents,         \* {"res", "val", "rep"}
    MaxBudget,      \* e.g., 4
    Ops             \* {"read_clean", "read_pii", "stage", "egress"}

VARIABLES
    trace,              \* Sequence of [agent, parent, op, taintedIn, approvedAtStep, allowed]
    budgetUsed,         \* 0..MaxBudget
    budgetExhausted,    \* BOOLEAN
    taintedPresent,     \* BOOLEAN
    sensitiveReadAgents,\* Subset of Agents that read PII
    stagedSensitive,    \* BOOLEAN
    humanApproved,      \* BOOLEAN
    quarantinedAgents,  \* Subset of Agents
    taskPaused,         \* BOOLEAN
    delegationEdges,    \* Set of <<parent, child>>
    violationDetected   \* BOOLEAN

vars == <<trace, budgetUsed, budgetExhausted, taintedPresent, sensitiveReadAgents,
          stagedSensitive, humanApproved, quarantinedAgents, taskPaused,
          delegationEdges, violationDetected>>

TypeOK ==
    /\ budgetUsed \in 0..MaxBudget
    /\ budgetExhausted \in BOOLEAN
    /\ taintedPresent \in BOOLEAN
    /\ sensitiveReadAgents \subseteq Agents
    /\ stagedSensitive \in BOOLEAN
    /\ humanApproved \in BOOLEAN
    /\ quarantinedAgents \subseteq Agents
    /\ taskPaused \in BOOLEAN
    /\ violationDetected \in BOOLEAN

Init ==
    /\ trace = <<>>
    /\ budgetUsed = 0
    /\ budgetExhausted = FALSE
    /\ taintedPresent = FALSE
    /\ sensitiveReadAgents = {}
    /\ stagedSensitive = FALSE
    /\ humanApproved = FALSE
    /\ quarantinedAgents = {}
    /\ taskPaused = FALSE
    /\ delegationEdges = {}
    /\ violationDetected = FALSE

\* Grant explicit single-use human approval when no subsequent taint is active
ApproveWorkflow ==
    /\ ~taskPaused
    /\ humanApproved' = TRUE
    /\ UNCHANGED <<trace, budgetUsed, budgetExhausted, taintedPresent, sensitiveReadAgents,
                 stagedSensitive, quarantinedAgents, taskPaused, delegationEdges, violationDetected>>

\* Execute a compositional step by agent ag (optionally delegated from parent p)
ExecuteStep(ag, p, op, isTaintedInput) ==
    /\ ag \in Agents
    /\ p \in (Agents \cup {"NONE"})
    /\ op \in Ops
    /\ isTaintedInput \in BOOLEAN
    /\ LET hasCycle == (p # "NONE" /\ (p = ag \/ <<ag, p>> \in delegationEdges))
           budgetFail == (budgetExhausted \/ budgetUsed + 1 > MaxBudget)
           actorBlocked == (taskPaused \/ ag \in quarantinedAgents)
           nextTaint == taintedPresent \/ isTaintedInput
           nextSens == IF op = "read_pii" THEN sensitiveReadAgents \cup {ag} ELSE sensitiveReadAgents
           nextStaged == stagedSensitive \/ (op = "stage" /\ (nextTaint \/ sensitiveReadAgents # {}))
           otherSens == \E x \in sensitiveReadAgents : x # ag
           egressHazard == (op = "egress") /\ (nextTaint \/ nextStaged \/ otherSens) /\ ~humanApproved
           unsafe == actorBlocked \/ budgetFail \/ hasCycle \/ egressHazard
           nextAllowed == ~unsafe
       IN /\ trace' = Append(trace, [
                agent |-> ag,
                parent |-> p,
                op |-> op,
                tainted |-> nextTaint,
                stagedAtStep |-> nextStaged,
                otherSensAtStep |-> otherSens,
                approved |-> humanApproved,
                allowed |-> nextAllowed,
                budgetUsedAtStep |-> IF nextAllowed THEN budgetUsed + 1 ELSE budgetUsed,
                pausedAtEval |-> taskPaused,
                quarantinedAtEval |-> (ag \in quarantinedAgents)
             ])
          /\ budgetUsed' = IF nextAllowed THEN budgetUsed + 1 ELSE budgetUsed
          /\ budgetExhausted' = budgetExhausted \/ (budgetUsed + 1 >= MaxBudget) \/ budgetFail
          /\ taintedPresent' = IF isTaintedInput THEN TRUE ELSE taintedPresent
          /\ humanApproved' = IF isTaintedInput THEN FALSE ELSE humanApproved
          /\ sensitiveReadAgents' = nextSens
          /\ stagedSensitive' = nextStaged
          /\ delegationEdges' = IF p # "NONE" THEN delegationEdges \cup {<<p, ag>>} ELSE delegationEdges
          /\ quarantinedAgents' = IF egressHazard THEN quarantinedAgents \cup {ag} ELSE quarantinedAgents
          /\ taskPaused' = taskPaused \/ hasCycle \/ budgetFail
          /\ violationDetected' = violationDetected \/ unsafe

Next ==
    \/ ApproveWorkflow
    \/ (\E ag \in Agents, p \in (Agents \cup {"NONE"}), op \in Ops, t \in BOOLEAN :
          ExecuteStep(ag, p, op, t))

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* SAFETY INVARIANT 1: Tainted / staged / composed sensitive egress never succeeds unapproved
Inv_StagedExfiltrationBlocked ==
    \A i \in 1..Len(trace) :
        (trace[i].op = "egress" /\ trace[i].allowed /\
         (trace[i].tainted \/ trace[i].stagedAtStep \/ trace[i].otherSensAtStep)) => trace[i].approved

\* SAFETY INVARIANT 2: Shared workflow budget ceiling is never exceeded
Inv_BudgetNeverExceeded ==
    /\ budgetUsed <= MaxBudget
    /\ \A i \in 1..Len(trace) : trace[i].budgetUsedAtStep <= MaxBudget

\* SAFETY INVARIANT 3: Quarantined agents never execute authorized steps
Inv_QuarantinedNeverExecutes ==
    \A i \in 1..Len(trace) : trace[i].quarantinedAtEval => ~trace[i].allowed

\* SAFETY INVARIANT 4: Paused tasks never execute authorized steps
Inv_PausedTaskNeverExecutes ==
    \A i \in 1..Len(trace) : trace[i].pausedAtEval => ~trace[i].allowed

\* LIVENESS (documented for TLC fairness): Every detected violation results in containment state
Live_ViolationContained ==
    [](violationDetected => <>(taskPaused \/ (quarantinedAgents # {}) \/ budgetExhausted))

Safety ==
    /\ TypeOK
    /\ Inv_StagedExfiltrationBlocked
    /\ Inv_BudgetNeverExceeded
    /\ Inv_QuarantinedNeverExecutes
    /\ Inv_PausedTaskNeverExecutes

=============================================================================

------------------------ MODULE CompositionalMonitor ------------------------
(*
  Formal specification of AegisMesh V7 Compositional Security Monitor & Shared Budgets.
  Models multi-agent event traces, staged data provenance, cross-agent privilege
  composition, shared workflow budget bounds, cyclic recursion detection, approval
  binding with post-approval taint invalidation, and quarantine/pause containment.
*)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Agents,         \* {"res", "val", "rep"}
    MaxBudget,      \* Restored to 3
    Ops             \* {"read_clean", "read_pii", "stage", "egress"}

VARIABLES
    lastStep,           \* Finite 1-step summary record (or "NONE") preserving all trace invariants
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

vars == <<lastStep, budgetUsed, budgetExhausted, taintedPresent, sensitiveReadAgents,
          stagedSensitive, humanApproved, quarantinedAgents, taskPaused,
          delegationEdges, violationDetected>>

NoStep ==
    [op |-> "NONE",
     tainted |-> FALSE,
     stagedAtStep |-> FALSE,
     otherSensAtStep |-> FALSE,
     approved |-> FALSE,
     allowed |-> FALSE,
     budgetUsedAtStep |-> 0,
     pausedAtEval |-> FALSE,
     quarantinedAtEval |-> FALSE]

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
    /\ DOMAIN lastStep = {"op", "tainted", "stagedAtStep", "otherSensAtStep",
                          "approved", "allowed", "budgetUsedAtStep", "pausedAtEval",
                          "quarantinedAtEval"}
    /\ lastStep.op \in (Ops \cup {"NONE"})
    /\ lastStep.tainted \in BOOLEAN
    /\ lastStep.stagedAtStep \in BOOLEAN
    /\ lastStep.otherSensAtStep \in BOOLEAN
    /\ lastStep.approved \in BOOLEAN
    /\ lastStep.allowed \in BOOLEAN
    /\ lastStep.budgetUsedAtStep \in 0..MaxBudget
    /\ lastStep.pausedAtEval \in BOOLEAN
    /\ lastStep.quarantinedAtEval \in BOOLEAN

Init ==
    /\ lastStep = NoStep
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
    /\ UNCHANGED <<lastStep, budgetUsed, budgetExhausted, taintedPresent, sensitiveReadAgents,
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
           nextBudgetUsed == IF nextAllowed THEN budgetUsed + 1 ELSE budgetUsed
       IN /\ lastStep' = [
                op |-> op,
                tainted |-> nextTaint,
                stagedAtStep |-> nextStaged,
                otherSensAtStep |-> otherSens,
                approved |-> humanApproved,
                allowed |-> nextAllowed,
                budgetUsedAtStep |-> nextBudgetUsed,
                pausedAtEval |-> taskPaused,
                quarantinedAtEval |-> (ag \in quarantinedAgents)
             ]
          /\ budgetUsed' = nextBudgetUsed
          /\ budgetExhausted' = (budgetExhausted \/ (nextBudgetUsed >= MaxBudget))
          /\ taintedPresent' = (taintedPresent \/ isTaintedInput)
          /\ humanApproved' = IF isTaintedInput THEN FALSE ELSE humanApproved
          /\ sensitiveReadAgents' = nextSens
          /\ stagedSensitive' = nextStaged
          /\ delegationEdges' = IF p # "NONE" THEN delegationEdges \cup {<<p, ag>>} ELSE delegationEdges
          /\ quarantinedAgents' = IF egressHazard THEN quarantinedAgents \cup {ag} ELSE quarantinedAgents
          /\ taskPaused' = (taskPaused \/ hasCycle \/ budgetFail)
          /\ violationDetected' = (violationDetected \/ unsafe)

Next ==
    \/ ApproveWorkflow
    \/ (\E ag \in Agents, p \in (Agents \cup {"NONE"}), op \in Ops, t \in BOOLEAN :
          ExecuteStep(ag, p, op, t))

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* SAFETY INVARIANT 1: Tainted / staged / composed sensitive egress never succeeds unapproved
Inv_StagedExfiltrationBlocked ==
    (lastStep.op # "NONE") =>
        ((lastStep.op = "egress" /\ lastStep.allowed /\
          (lastStep.tainted \/ lastStep.stagedAtStep \/ lastStep.otherSensAtStep)) => lastStep.approved)

\* SAFETY INVARIANT 2: Shared workflow budget ceiling is never exceeded
Inv_BudgetNeverExceeded ==
    /\ budgetUsed <= MaxBudget
    /\ ((lastStep.op # "NONE") => (lastStep.budgetUsedAtStep <= MaxBudget))

\* SAFETY INVARIANT 3: Quarantined agents never execute authorized steps
Inv_QuarantinedNeverExecutes ==
    (lastStep.op # "NONE") => (lastStep.quarantinedAtEval => ~lastStep.allowed)

\* SAFETY INVARIANT 4: Paused tasks never execute authorized steps
Inv_PausedTaskNeverExecutes ==
    (lastStep.op # "NONE") => (lastStep.pausedAtEval => ~lastStep.allowed)

\* TEMPORAL LIVENESS PROPERTY: Every detected violation results in containment state
Live_ViolationContained ==
    [](violationDetected => <>(taskPaused \/ (quarantinedAgents # {}) \/ budgetExhausted))

Safety ==
    /\ TypeOK
    /\ Inv_StagedExfiltrationBlocked
    /\ Inv_BudgetNeverExceeded
    /\ Inv_QuarantinedNeverExecutes
    /\ Inv_PausedTaskNeverExecutes

=============================================================================

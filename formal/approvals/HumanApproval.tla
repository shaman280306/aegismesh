----------------------------- MODULE HumanApproval -----------------------------
(*
  Formal specification of AegisMesh Human-in-the-Loop (HITL) Approval State Machine.
  Covers PENDING -> APPROVED / REJECTED / EXPIRED / CANCELLED, strict tuple binding,
  single-use approval consumption, expiration bounds, and post-approval taint rejection.
*)
EXTENDS Naturals

CONSTANTS
    Tuples,     \* e.g., {"T1_A1_write_r1", "T2_A1_write_r1", "T1_A1_delete_r2"}
    MaxTime     \* e.g., 3

VARIABLES
    status,         \* "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED" | "CANCELLED"
    boundTuple,     \* Element of Tuples
    expiry,         \* 1..MaxTime
    now,            \* 0..MaxTime
    consumed,       \* BOOLEAN (prevents approval replay)
    postTainted,    \* BOOLEAN (taint observed after approval timestamp)
    stateMutated,   \* BOOLEAN
    executedTuples  \* Set of tuples that actually mutated protected state

vars == <<status, boundTuple, expiry, now, consumed, postTainted, stateMutated, executedTuples>>

TypeOK ==
    /\ status \in {"PENDING", "APPROVED", "REJECTED", "EXPIRED", "CANCELLED"}
    /\ boundTuple \in Tuples
    /\ now \in 0..MaxTime
    /\ consumed \in BOOLEAN
    /\ postTainted \in BOOLEAN
    /\ stateMutated \in BOOLEAN

Init ==
    /\ status = "PENDING"
    /\ boundTuple = "T1_A1_write_r1"
    /\ expiry = 2
    /\ now = 0
    /\ consumed = FALSE
    /\ postTainted = FALSE
    /\ stateMutated = FALSE
    /\ executedTuples = {}

Approve ==
    /\ status = "PENDING"
    /\ now < expiry
    /\ status' = "APPROVED"
    /\ UNCHANGED <<boundTuple, expiry, now, consumed, postTainted, stateMutated, executedTuples>>

Reject ==
    /\ status = "PENDING"
    /\ status' = "REJECTED"
    /\ UNCHANGED <<boundTuple, expiry, now, consumed, postTainted, stateMutated, executedTuples>>

Cancel ==
    /\ status \in {"PENDING", "APPROVED"}
    /\ ~consumed
    /\ status' = "CANCELLED"
    /\ UNCHANGED <<boundTuple, expiry, now, consumed, postTainted, stateMutated, executedTuples>>

ExpireTick ==
    /\ now < MaxTime
    /\ LET nextNow == now + 1
       IN /\ now' = nextNow
          /\ status' = IF status = "PENDING" /\ nextNow >= expiry THEN "EXPIRED" ELSE status
          /\ UNCHANGED <<boundTuple, expiry, consumed, postTainted, stateMutated, executedTuples>>

InjectPostApprovalTaint ==
    /\ ~postTainted
    /\ postTainted' = TRUE
    /\ UNCHANGED <<status, boundTuple, expiry, now, consumed, stateMutated, executedTuples>>

ExecuteApproved(reqTuple) ==
    /\ reqTuple \in Tuples
    /\ status = "APPROVED"
    /\ reqTuple = boundTuple
    /\ ~consumed
    /\ now < expiry
    /\ ~postTainted
    /\ consumed' = TRUE
    /\ stateMutated' = TRUE
    /\ executedTuples' = executedTuples \cup {reqTuple}
    /\ UNCHANGED <<status, boundTuple, expiry, now, postTainted>>

Next ==
    \/ Approve
    \/ Reject
    \/ Cancel
    \/ ExpireTick
    \/ InjectPostApprovalTaint
    \/ (\E t \in Tuples : ExecuteApproved(t))

Spec == Init /\ [][Next]_vars

\* Unapproved / non-APPROVED actions cannot mutate protected state
Inv_OnlyApprovedMutates ==
    stateMutated => (status = "APPROVED" /\ consumed)

\* Approval is strictly bound to original (task, identity, action, resource)
Inv_TupleBound ==
    \A t \in executedTuples : t = boundTuple

\* Expired or post-tainted approvals cannot leave unauthorized state mutations
Inv_NoUnauthorizedReplayOrPostTaint ==
    (status \in {"REJECTED", "EXPIRED", "CANCELLED"}) => ~stateMutated

Safety ==
    /\ TypeOK
    /\ Inv_OnlyApprovedMutates
    /\ Inv_TupleBound
    /\ Inv_NoUnauthorizedReplayOrPostTaint

=============================================================================

--------------------------- MODULE MerkleTransparency ---------------------------
(*
  AegisMesh V7 Milestone 4 Formal Specification:
  Append-Only Merkle Transparency Log, Signed Tree Heads (STH),
  External Witness Consistency & Split-View / Rollback Detection.

  Bounded model-checking parameters:
    MAX_LEAVES = 3
    VIEW_TAGS = {"V1", "V2"}  (distinct append histories to model equivocation)
*)

EXTENDS Integers, Sequences, FiniteSets

CONSTANTS MAX_LEAVES

VARIABLES
    logLeaves,           \* Sequence of abstract leaf tags in authoritative log
    checkpoints,         \* Set of all submitted checkpoints [size |-> Nat, root |-> Tuple, sigValid |-> Bool]
    acceptedCheckpoints, \* Subset of checkpoints accepted by the witness
    rejectedRecords,     \* Set of [ckpt, witnessSizeAtEval, reason] per rejected submission
    lastOutcome,         \* Latest checkpoint verification outcome (or "NONE" on non-checkpoint actions)
    witnessedSize,       \* Highest checkpoint tree size accepted by independent witness
    witnessedRoot,       \* Root history at witnessedSize
    rollbackAttacked,    \* Flag: adversary rolled back primary logLeaves
    splitViewAttempted   \* Flag: adversary presented equivocating root

vars == <<logLeaves, checkpoints, acceptedCheckpoints, rejectedRecords, lastOutcome,
          witnessedSize, witnessedRoot, rollbackAttacked, splitViewAttempted>>

LeafValues == {"L1", "L2", "ALT"}
Reasons == {"BAD_SIG", "ROLLBACK", "SPLIT_VIEW"}
OutcomeKinds == {"ACCEPTED", "BAD_SIG", "ROLLBACK", "SPLIT_VIEW"}

NoOutcome ==
    [kind |-> "NONE",
     ckpt |-> [size |-> 1, root |-> << "L1" >>, sigValid |-> TRUE],
     prevSize |-> 0,
     prevRoot |-> << >>]

IsValidCkpt(c) ==
    /\ DOMAIN c = {"size", "root", "sigValid"}
    /\ c.size \in 1..MAX_LEAVES
    /\ c.sigValid \in BOOLEAN
    /\ Len(c.root) = c.size
    /\ \A i \in 1..c.size : c.root[i] \in LeafValues

TypeOK ==
    /\ Len(logLeaves) \in 0..MAX_LEAVES
    /\ \A i \in 1..Len(logLeaves) : logLeaves[i] \in {"L1", "L2"}
    /\ \A c \in checkpoints : IsValidCkpt(c)
    /\ acceptedCheckpoints \subseteq checkpoints
    /\ \A r \in rejectedRecords :
        /\ DOMAIN r = {"ckpt", "witnessSizeAtEval", "reason"}
        /\ r.ckpt \in checkpoints
        /\ r.witnessSizeAtEval \in 0..MAX_LEAVES
        /\ r.reason \in Reasons
    /\ DOMAIN lastOutcome = {"kind", "ckpt", "prevSize", "prevRoot"}
    /\ lastOutcome.kind \in (OutcomeKinds \cup {"NONE"})
    /\ IsValidCkpt(lastOutcome.ckpt)
    /\ lastOutcome.prevSize \in 0..MAX_LEAVES
    /\ Len(lastOutcome.prevRoot) = lastOutcome.prevSize
    /\ (lastOutcome.kind # "NONE" =>
        (/\ lastOutcome.ckpt \in checkpoints
         /\ \A i \in 1..lastOutcome.prevSize : lastOutcome.prevRoot[i] \in LeafValues))
    /\ witnessedSize \in 0..MAX_LEAVES
    /\ Len(witnessedRoot) = witnessedSize
    /\ \A i \in 1..witnessedSize : witnessedRoot[i] \in {"L1", "L2"}
    /\ rollbackAttacked \in BOOLEAN
    /\ splitViewAttempted \in BOOLEAN

Init ==
    /\ logLeaves = << >>
    /\ checkpoints = {}
    /\ acceptedCheckpoints = {}
    /\ rejectedRecords = {}
    /\ lastOutcome = NoOutcome
    /\ witnessedSize = 0
    /\ witnessedRoot = << >>
    /\ rollbackAttacked = FALSE
    /\ splitViewAttempted = FALSE

AppendLeaf(tag) ==
    /\ Len(logLeaves) < MAX_LEAVES
    /\ logLeaves' = Append(logLeaves, tag)
    /\ lastOutcome' = NoOutcome
    /\ UNCHANGED <<checkpoints, acceptedCheckpoints, rejectedRecords, witnessedSize, witnessedRoot, rollbackAttacked, splitViewAttempted>>

\* Shared witness verification gate for both honest checkpoints and equivocating submissions
ProcessCheckpoint(ckpt) ==
    /\ checkpoints' = checkpoints \cup {ckpt}
    /\ IF ~ckpt.sigValid
       THEN /\ rejectedRecords' = rejectedRecords \cup {[ckpt |-> ckpt, witnessSizeAtEval |-> witnessedSize, reason |-> "BAD_SIG"]}
            /\ lastOutcome' = [kind |-> "BAD_SIG", ckpt |-> ckpt, prevSize |-> witnessedSize, prevRoot |-> witnessedRoot]
            /\ UNCHANGED <<acceptedCheckpoints, witnessedSize, witnessedRoot>>
       ELSE IF ckpt.size < witnessedSize
       THEN /\ rejectedRecords' = rejectedRecords \cup {[ckpt |-> ckpt, witnessSizeAtEval |-> witnessedSize, reason |-> "ROLLBACK"]}
            /\ lastOutcome' = [kind |-> "ROLLBACK", ckpt |-> ckpt, prevSize |-> witnessedSize, prevRoot |-> witnessedRoot]
            /\ UNCHANGED <<acceptedCheckpoints, witnessedSize, witnessedRoot>>
       ELSE IF ckpt.size = witnessedSize /\ ckpt.root # witnessedRoot
       THEN /\ rejectedRecords' = rejectedRecords \cup {[ckpt |-> ckpt, witnessSizeAtEval |-> witnessedSize, reason |-> "SPLIT_VIEW"]}
            /\ lastOutcome' = [kind |-> "SPLIT_VIEW", ckpt |-> ckpt, prevSize |-> witnessedSize, prevRoot |-> witnessedRoot]
            /\ UNCHANGED <<acceptedCheckpoints, witnessedSize, witnessedRoot>>
       ELSE IF witnessedSize > 0 /\ ckpt.size > witnessedSize /\ SubSeq(ckpt.root, 1, witnessedSize) # witnessedRoot
       THEN /\ rejectedRecords' = rejectedRecords \cup {[ckpt |-> ckpt, witnessSizeAtEval |-> witnessedSize, reason |-> "SPLIT_VIEW"]}
            /\ lastOutcome' = [kind |-> "SPLIT_VIEW", ckpt |-> ckpt, prevSize |-> witnessedSize, prevRoot |-> witnessedRoot]
            /\ UNCHANGED <<acceptedCheckpoints, witnessedSize, witnessedRoot>>
       ELSE
            /\ acceptedCheckpoints' = acceptedCheckpoints \cup {ckpt}
            /\ witnessedSize' = ckpt.size
            /\ witnessedRoot' = ckpt.root
            /\ lastOutcome' = [kind |-> "ACCEPTED", ckpt |-> ckpt, prevSize |-> witnessedSize, prevRoot |-> witnessedRoot]
            /\ UNCHANGED rejectedRecords

PublishCheckpoint(sigValid) ==
    /\ Len(logLeaves) > 0
    /\ ProcessCheckpoint([size |-> Len(logLeaves), root |-> logLeaves, sigValid |-> sigValid])
    /\ UNCHANGED <<logLeaves, rollbackAttacked, splitViewAttempted>>

\* Adversary rolls back primary logLeaves once (at most one fork cycle preserves bounded state space)
AdversaryRollbackDB ==
    /\ Len(logLeaves) > 1
    /\ ~rollbackAttacked
    /\ \E keepLen \in 1..(Len(logLeaves) - 1) :
        logLeaves' = SubSeq(logLeaves, 1, keepLen)
    /\ rollbackAttacked' = TRUE
    /\ lastOutcome' = NoOutcome
    /\ UNCHANGED <<checkpoints, acceptedCheckpoints, rejectedRecords, witnessedSize, witnessedRoot, splitViewAttempted>>

\* Adversary presents an equivocating validly-signed checkpoint at witnessedSize
AdversaryEquivocate(altTag) ==
    /\ witnessedSize > 0
    /\ LET fakeRoot == SubSeq(witnessedRoot, 1, witnessedSize - 1) \o << altTag >>
           ckpt == [size |-> witnessedSize, root |-> fakeRoot, sigValid |-> TRUE]
       IN
        /\ ProcessCheckpoint(ckpt)
        /\ splitViewAttempted' = TRUE
        /\ UNCHANGED <<logLeaves, rollbackAttacked>>

Next ==
    \/ (\E t \in {"L1", "L2"} : AppendLeaf(t))
    \/ PublishCheckpoint(TRUE)
    \/ PublishCheckpoint(FALSE)
    \/ AdversaryRollbackDB
    \/ (\E t \in {"ALT"} : AdversaryEquivocate(t))

Spec == Init /\ [][Next]_vars

\* STATE INVARIANT 1: Witnessed head size matches witnessed root length
Inv_WitnessSizeMatchesRootLen ==
    witnessedSize = Len(witnessedRoot)

\* STATE INVARIANT 2: Invalid signatures are never accepted and every bad-sig submission is recorded
Inv_NoAcceptedBadSignature ==
    /\ (\A c \in acceptedCheckpoints : c.sigValid)
    /\ ((lastOutcome.kind # "NONE" /\ ~lastOutcome.ckpt.sigValid) =>
        (lastOutcome.kind = "BAD_SIG" /\
         [ckpt |-> lastOutcome.ckpt, witnessSizeAtEval |-> lastOutcome.prevSize, reason |-> "BAD_SIG"] \in rejectedRecords))
    /\ (witnessedSize > 0 =>
        \E c \in acceptedCheckpoints : c.sigValid /\ c.size = witnessedSize /\ c.root = witnessedRoot)

\* STATE INVARIANT 3: Accepted checkpoint history is pairwise prefix-consistent with witnessedRoot
Inv_AcceptedHistoryPrefixConsistent ==
    /\ (\A c1, c2 \in acceptedCheckpoints :
        c1.size <= c2.size => SubSeq(c2.root, 1, c1.size) = c1.root)
    /\ (\A c \in acceptedCheckpoints :
        c.size <= witnessedSize /\ SubSeq(witnessedRoot, 1, c.size) = c.root)

\* STATE INVARIANT 4: Rollback attempts are individually rejected and never shrink witnessedSize
Inv_NoRollbackAccepted ==
    /\ (\A c \in acceptedCheckpoints : c.size <= witnessedSize)
    /\ ((lastOutcome.kind # "NONE" /\ lastOutcome.ckpt.sigValid /\ lastOutcome.ckpt.size < lastOutcome.prevSize) =>
        (lastOutcome.kind = "ROLLBACK" /\
         [ckpt |-> lastOutcome.ckpt, witnessSizeAtEval |-> lastOutcome.prevSize, reason |-> "ROLLBACK"] \in rejectedRecords /\
         witnessedSize = lastOutcome.prevSize))
    /\ ((rollbackAttacked /\ \E c \in acceptedCheckpoints : c.size > Len(logLeaves)) =>
        witnessedSize > Len(logLeaves))

\* STATE INVARIANT 5: Split-view checkpoints (same-size conflict or divergent prefix) are never accepted silently
Inv_NoSilentSplitViewAccepted ==
    (lastOutcome.kind # "NONE" /\ lastOutcome.ckpt.sigValid /\
     ((lastOutcome.ckpt.size = lastOutcome.prevSize /\ lastOutcome.ckpt.root # lastOutcome.prevRoot) \/
      (lastOutcome.prevSize > 0 /\ lastOutcome.ckpt.size > lastOutcome.prevSize /\
       SubSeq(lastOutcome.ckpt.root, 1, lastOutcome.prevSize) # lastOutcome.prevRoot))) =>
        (lastOutcome.kind = "SPLIT_VIEW" /\
         [ckpt |-> lastOutcome.ckpt, witnessSizeAtEval |-> lastOutcome.prevSize, reason |-> "SPLIT_VIEW"] \in rejectedRecords /\
         witnessedRoot = lastOutcome.prevRoot)

Safety ==
    /\ TypeOK
    /\ Inv_WitnessSizeMatchesRootLen
    /\ Inv_NoAcceptedBadSignature
    /\ Inv_AcceptedHistoryPrefixConsistent
    /\ Inv_NoRollbackAccepted
    /\ Inv_NoSilentSplitViewAccepted

\* ACTION PROPERTIES (safety-temporal monotonicity & append-only ledger invariants across steps)
Prop_WitnessMonotonicPrefix ==
    [][witnessedSize' >= witnessedSize /\ SubSeq(witnessedRoot', 1, witnessedSize) = witnessedRoot]_vars

Prop_AcceptedHistoryAppendOnly ==
    [][acceptedCheckpoints \subseteq acceptedCheckpoints']_vars

Prop_CheckpointsAppendOnly ==
    [][checkpoints \subseteq checkpoints']_vars

=============================================================================

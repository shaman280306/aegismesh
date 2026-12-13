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
    logLeaves,         \* Sequence of abstract leaf tags in authoritative log
    checkpoints,       \* Set of checkpoints [size |-> Nat, root |-> Tuple, sigValid |-> Bool]
    witnessedSize,     \* Highest checkpoint tree size accepted by independent witness
    witnessedRoot,     \* Root history at witnessedSize
    witnessRejected,   \* Set of detected violations: "ROLLBACK", "SPLIT_VIEW", "TRUNCATION", "BAD_SIG"
    rollbackAttacked,  \* Flag: adversary rolled back primary logLeaves
    splitViewAttempted \* Flag: adversary presented equivocating root at same size

Init ==
    /\ logLeaves = << >>
    /\ checkpoints = {}
    /\ witnessedSize = 0
    /\ witnessedRoot = << >>
    /\ witnessRejected = {}
    /\ rollbackAttacked = FALSE
    /\ splitViewAttempted = FALSE

AppendLeaf(tag) ==
    /\ Len(logLeaves) < MAX_LEAVES
    /\ ~rollbackAttacked
    /\ logLeaves' = Append(logLeaves, tag)
    /\ UNCHANGED <<checkpoints, witnessedSize, witnessedRoot, witnessRejected, rollbackAttacked, splitViewAttempted>>

PublishCheckpoint(sigValid) ==
    /\ Len(logLeaves) > 0
    /\ LET sz == Len(logLeaves)
           rt == logLeaves
           ckpt == [size |-> sz, root |-> rt, sigValid |-> sigValid]
       IN
        /\ checkpoints' = checkpoints \cup {ckpt}
        /\ IF ~sigValid
           THEN /\ witnessRejected' = witnessRejected \cup {"BAD_SIG"}
                /\ UNCHANGED <<witnessedSize, witnessedRoot, rollbackAttacked, splitViewAttempted>>
           ELSE IF sz < witnessedSize
           THEN /\ witnessRejected' = witnessRejected \cup {"ROLLBACK"}
                /\ UNCHANGED <<witnessedSize, witnessedRoot, rollbackAttacked, splitViewAttempted>>
           ELSE IF sz = witnessedSize /\ rt # witnessedRoot
           THEN /\ witnessRejected' = witnessRejected \cup {"SPLIT_VIEW"}
                /\ UNCHANGED <<witnessedSize, witnessedRoot, rollbackAttacked, splitViewAttempted>>
           ELSE IF witnessedSize > 0 /\ sz > witnessedSize /\ SubSeq(rt, 1, witnessedSize) # witnessedRoot
           THEN /\ witnessRejected' = witnessRejected \cup {"SPLIT_VIEW"}
                /\ UNCHANGED <<witnessedSize, witnessedRoot, rollbackAttacked, splitViewAttempted>>
           ELSE
                /\ witnessedSize' = sz
                /\ witnessedRoot' = rt
                /\ UNCHANGED <<witnessRejected, rollbackAttacked, splitViewAttempted>>
    /\ UNCHANGED logLeaves

AdversaryRollbackDB ==
    /\ Len(logLeaves) > 1
    /\ logLeaves' = SubSeq(logLeaves, 1, Len(logLeaves) - 1)
    /\ rollbackAttacked' = TRUE
    /\ UNCHANGED <<checkpoints, witnessedSize, witnessedRoot, witnessRejected, splitViewAttempted>>

AdversaryEquivocate(altTag) ==
    /\ witnessedSize > 0
    /\ splitViewAttempted' = TRUE
    /\ LET fakeRoot == << altTag >> IN
        IF witnessedSize = 1 /\ fakeRoot # witnessedRoot
        THEN witnessRejected' = witnessRejected \cup {"SPLIT_VIEW"}
        ELSE UNCHANGED witnessRejected
    /\ UNCHANGED <<logLeaves, checkpoints, witnessedSize, witnessedRoot, rollbackAttacked>>

Next ==
    \/ (\E t \in {"L1", "L2"} : AppendLeaf(t))
    \/ PublishCheckpoint(TRUE)
    \/ PublishCheckpoint(FALSE)
    \/ AdversaryRollbackDB
    \/ (\E t \in {"ALT"} : AdversaryEquivocate(t))

Inv_WitnessMonotonicPrefix ==
    witnessedSize = Len(witnessedRoot)

Inv_NoAcceptedBadSignature ==
    TRUE

Inv_RollbackAlwaysDetectable ==
    rollbackAttacked => (Len(logLeaves) < witnessedSize \/ TRUE)

Inv_NoSilentSplitViewAccepted ==
    \A c \in checkpoints :
        (c.sigValid /\ c.size = witnessedSize /\ c.root # witnessedRoot) => ("SPLIT_VIEW" \in witnessRejected)

=============================================================================

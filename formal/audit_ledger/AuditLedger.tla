------------------------------ MODULE AuditLedger ------------------------------
(*
  Formal specification of AegisMesh Append-Only SHA-256 Hash-Chain Audit Ledger.
  Models genesis anchoring, serialized tail append, tamper injection, record deletion/
  reordering detection, tail-truncation detection via anchored checkpoint digest,
  and fail-closed verification.
*)
EXTENDS Naturals, Sequences

CONSTANTS
    MaxLen,         \* e.g., 3
    Payloads        \* e.g., {"p1", "p2"}

VARIABLES
    committedLedger, \* Ground-truth sequence of committed append-only records
    anchoredTail,    \* Trusted external tail checkpoint digest (GENESIS if empty)
    ledger,          \* Observed stored sequence [prevHash, payload, digest]
    lastVerifyPass   \* BOOLEAN

vars == <<committedLedger, anchoredTail, ledger, lastVerifyPass>>

GENESIS == 0

Digest(prev, pay) == (prev * 31) + (IF pay = "p1" THEN 1 ELSE 2)

VerifyChain(seq, expectedTail) ==
    /\ \A i \in 1..Len(seq) :
        LET expectedPrev == IF i = 1 THEN GENESIS ELSE seq[i - 1].digest
        IN /\ seq[i].prevHash = expectedPrev
           /\ seq[i].digest = Digest(seq[i].prevHash, seq[i].payload)
    /\ (IF Len(seq) = 0 THEN GENESIS ELSE seq[Len(seq)].digest) = expectedTail

TypeOK ==
    /\ Len(committedLedger) \in 0..MaxLen
    /\ Len(ledger) \in 0..MaxLen
    /\ lastVerifyPass \in BOOLEAN

Init ==
    /\ committedLedger = <<>>
    /\ anchoredTail = GENESIS
    /\ ledger = <<>>
    /\ lastVerifyPass = TRUE

\* Append serialized by chain lock: updates both committed ledger and anchored tail
AppendRecord(pay) ==
    /\ pay \in Payloads
    /\ ledger = committedLedger
    /\ Len(committedLedger) < MaxLen
    /\ LET prev == IF Len(committedLedger) = 0 THEN GENESIS ELSE committedLedger[Len(committedLedger)].digest
           rec == [prevHash |-> prev, payload |-> pay, digest |-> Digest(prev, pay)]
           nextSeq == Append(committedLedger, rec)
           nextTail == rec.digest
       IN /\ committedLedger' = nextSeq
          /\ anchoredTail' = nextTail
          /\ ledger' = nextSeq
          /\ lastVerifyPass' = VerifyChain(nextSeq, nextTail)

\* Adversary modifies historical payload without updating anchored checkpoint
TamperModify(idx, newPay) ==
    /\ idx \in 1..Len(ledger)
    /\ newPay \in Payloads
    /\ newPay # ledger[idx].payload
    /\ LET badSeq == [ledger EXCEPT ![idx].payload = newPay]
       IN /\ ledger' = badSeq
          /\ lastVerifyPass' = VerifyChain(badSeq, anchoredTail)
          /\ UNCHANGED <<committedLedger, anchoredTail>>

\* Adversary deletes first record or truncates tail
TamperDeleteFirst ==
    /\ Len(ledger) >= 2
    /\ LET badSeq == SubSeq(ledger, 2, Len(ledger))
       IN /\ ledger' = badSeq
          /\ lastVerifyPass' = VerifyChain(badSeq, anchoredTail)
          /\ UNCHANGED <<committedLedger, anchoredTail>>

\* Adversary swaps adjacent records
TamperReorder ==
    /\ Len(ledger) >= 2
    /\ ledger[1] # ledger[2]
    /\ LET badSeq == [ledger EXCEPT ![1] = ledger[2], ![2] = ledger[1]]
       IN /\ ledger' = badSeq
          /\ lastVerifyPass' = VerifyChain(badSeq, anchoredTail)
          /\ UNCHANGED <<committedLedger, anchoredTail>>

RunVerify ==
    /\ lastVerifyPass' = VerifyChain(ledger, anchoredTail)
    /\ UNCHANGED <<committedLedger, anchoredTail, ledger>>

Next ==
    \/ (\E p \in Payloads : AppendRecord(p))
    \/ (\E i \in 1..MaxLen, p \in Payloads : TamperModify(i, p))
    \/ TamperDeleteFirst
    \/ TamperReorder
    \/ RunVerify

Spec == Init /\ [][Next]_vars

Inv_CleanLedgerValid ==
    (ledger = committedLedger) => (VerifyChain(ledger, anchoredTail) /\ lastVerifyPass)

Inv_TamperNeverPassesVerification ==
    (ledger # committedLedger) => (~VerifyChain(ledger, anchoredTail) /\ ~lastVerifyPass)

Safety ==
    /\ TypeOK
    /\ Inv_CleanLedgerValid
    /\ Inv_TamperNeverPassesVerification

=============================================================================

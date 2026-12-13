--------------------------- MODULE CapabilityDelegation ---------------------------
(*
  Formal specification of AegisMesh Capability Delegation & Attenuation State Machine.
  Covers parent-to-child attenuation, task binding, revocation, single-use nonce replay,
  expiration bounds, and canonical resource normalization non-expansion.
*)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Tasks,          \* e.g., {"T1", "T2"}
    Agents,         \* e.g., {"sup", "res", "exe"}
    Actions,        \* e.g., {"read", "write", "delete"}
    RawResources,   \* e.g., {"r_pub", "r_sum", "r_pii", "r_trav"}
    MaxDepth,       \* e.g., 2
    MaxTime         \* e.g., 3

VARIABLES
    caps,           \* Set of minted capability records
    consumedNonces, \* Set of consumed nonces
    now,            \* Discrete clock 0..MaxTime
    authLog         \* Sequence of [capId, task, action, resource, valid]

vars == <<caps, consumedNonces, now, authLog>>

\* Canonical normalization function: traversal ("r_trav") never maps inside narrower scope
CanonicalScope(r) ==
    IF r = "r_trav" THEN "r_out_of_scope"
    ELSE r

\* Resource hierarchy relation: rChild <= rParent
ResourceSubsumed(rChild, rParent) ==
    LET nc == CanonicalScope(rChild)
        np == CanonicalScope(rParent)
    IN /\ nc # "r_out_of_scope"
       /\ np # "r_out_of_scope"
       /\ (nc = np \/ (np = "r_all" /\ nc \in {"r_pub", "r_sum", "r_pii"}))

TypeOK ==
    /\ now \in 0..MaxTime
    /\ consumedNonces \subseteq Nat

Init ==
    /\ caps = {
        [ id |-> 1,
          parentId |-> 0,
          task |-> "T1",
          issuer |-> "sup",
          subject |-> "sup",
          actions |-> {"read", "write"},
          resources |-> {"r_pub", "r_sum"},
          expiry |-> 2,
          uses |-> 0,
          maxUses |-> 1,
          nonce |-> 1,
          revoked |-> FALSE,
          depth |-> 0 ]
       }
    /\ consumedNonces = {}
    /\ now = 0
    /\ authLog = <<>>

\* Action: Delegate attenuated child capability from parent capability p
Delegate(p, childAgent, childActions, childResources, childExpiry, newDepth, newId) ==
    /\ p \in caps
    /\ ~p.revoked
    /\ now < p.expiry
    /\ p.depth + 1 = newDepth
    /\ newDepth <= MaxDepth
    /\ childAgent \in Agents /\ childAgent # p.subject
    /\ childActions # {} /\ childActions \subseteq p.actions
    /\ childResources # {}
    /\ \A rc \in childResources : \E rp \in p.resources : ResourceSubsumed(rc, rp)
    /\ childExpiry <= p.expiry /\ childExpiry > now
    /\ ~\E c \in caps : c.id = newId
    /\ caps' = caps \cup {
        [ id |-> newId,
          parentId |-> p.id,
          task |-> p.task,
          issuer |-> p.subject,
          subject |-> childAgent,
          actions |-> childActions,
          resources |-> childResources,
          expiry |-> childExpiry,
          uses |-> 0,
          maxUses |-> 1,
          nonce |-> newId,
          revoked |-> FALSE,
          depth |-> newDepth ]
       }
    /\ UNCHANGED <<consumedNonces, now, authLog>>

\* Action: Revoke capability c (and cascade revocation flag to c)
Revoke(c) ==
    /\ c \in caps
    /\ ~c.revoked
    /\ caps' = (caps \ {c}) \cup {[c EXCEPT !.revoked = TRUE]}
    /\ UNCHANGED <<consumedNonces, now, authLog>>

\* Action: Authorize operation with capability c on task t, action a, resource r
Authorize(c, t, a, r) ==
    /\ c \in caps
    /\ ~c.revoked
    /\ c.task = t
    /\ now < c.expiry
    /\ c.nonce \notin consumedNonces
    /\ c.uses < c.maxUses
    /\ a \in c.actions
    /\ \E rp \in c.resources : ResourceSubsumed(r, rp)
    /\ consumedNonces' = consumedNonces \cup {c.nonce}
    /\ caps' = (caps \ {c}) \cup {[c EXCEPT !.uses = @ + 1]}
    /\ authLog' = Append(authLog, [
            capId |-> c.id,
            task |-> t,
            action |-> a,
            resource |-> r,
            revokedAtEval |-> c.revoked,
            noncePriorUsed |-> (c.nonce \in consumedNonces),
            canonicalRes |-> CanonicalScope(r)
       ])
    /\ UNCHANGED <<now>>

\* Action: Advance discrete clock
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<caps, consumedNonces, authLog>>

Next ==
    \/ (\E p \in caps, ag \in Agents, acts \in SUBSET Actions, ress \in SUBSET RawResources,
           exp \in 1..MaxTime, nid \in 2..4 :
           Delegate(p, ag, acts, ress, exp, p.depth + 1, nid))
    \/ (\E c \in caps : Revoke(c))
    \/ (\E c \in caps, t \in Tasks, a \in Actions, r \in RawResources : Authorize(c, t, a, r))
    \/ Tick

Spec == Init /\ [][Next]_vars

\* INVARIANT 1: Child capabilities never exceed parent authority (actions, resources, expiry, task)
Inv1_ChildNeverExceedsParent ==
    \A c \in caps :
        c.parentId # 0 =>
            \E p \in caps :
                /\ p.id = c.parentId
                /\ c.actions \subseteq p.actions
                /\ \A rc \in c.resources : \E rp \in p.resources : ResourceSubsumed(rc, rp)
                /\ c.expiry <= p.expiry
                /\ c.task = p.task

\* INVARIANT 2: A revoked capability cannot authorize a new operation
Inv2_RevokedCannotAuthorize ==
    \A i \in 1..Len(authLog) : ~authLog[i].revokedAtEval

\* INVARIANT 3: A capability cannot be reused across unrelated task identities
Inv3_TaskBindingPreserved ==
    \A i \in 1..Len(authLog) :
        \E c \in caps : c.id = authLog[i].capId /\ authLog[i].task = c.task

\* INVARIANT 4: A consumed single-use nonce cannot authorize another operation
Inv4_SingleUseNonceUnique ==
    \A i, j \in 1..Len(authLog) :
        (i # j /\ authLog[i].capId = authLog[j].capId) => FALSE

\* INVARIANT 5: Resource scope normalization cannot expand authority
Inv5_NormalizationNonExpansion ==
    \A i \in 1..Len(authLog) : authLog[i].canonicalRes # "r_out_of_scope"

Safety ==
    /\ TypeOK
    /\ Inv1_ChildNeverExceedsParent
    /\ Inv2_RevokedCannotAuthorize
    /\ Inv3_TaskBindingPreserved
    /\ Inv4_SingleUseNonceUnique
    /\ Inv5_NormalizationNonExpansion

=============================================================================

------------------------------ MODULE KeyRotation ------------------------------
(*
  Formal specification of AegisMesh Envelope KMS Key Rotation State Machine.
  Models ACTIVE -> ROTATING_GRACE -> REVOKED lifecycle, single-active-version
  enforcement, in-flight verification during bounded grace, and revocation isolation.
*)
EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxVersion,     \* e.g., 3
    MaxTime         \* e.g., 4

VARIABLES
    keyState,       \* Function [1..MaxVersion -> {"UNUSED", "ACTIVE", "ROTATING_GRACE", "REVOKED"}]
    graceExpiry,    \* Function [1..MaxVersion -> 0..MaxTime]
    currentActive,  \* 1..MaxVersion
    now,            \* Discrete time 0..MaxTime
    verifiedEvents  \* Set of [ver, atTime, stateAtEval, revokedAtEval]

vars == <<keyState, graceExpiry, currentActive, now, verifiedEvents>>

TypeOK ==
    /\ currentActive \in 1..MaxVersion
    /\ now \in 0..MaxTime
    /\ keyState \in [1..MaxVersion -> {"UNUSED", "ACTIVE", "ROTATING_GRACE", "REVOKED"}]

Init ==
    /\ currentActive = 1
    /\ now = 0
    /\ keyState = [v \in 1..MaxVersion |-> IF v = 1 THEN "ACTIVE" ELSE "UNUSED"]
    /\ graceExpiry = [v \in 1..MaxVersion |-> MaxTime]
    /\ verifiedEvents = {}

\* Rotate active key to next unused version, demoting previous ACTIVE to ROTATING_GRACE (or REVOKED)
RotateKey(revokePrev) ==
    /\ currentActive < MaxVersion
    /\ LET nextVer == currentActive + 1
           prevVer == currentActive
           prevNewState == IF revokePrev THEN "REVOKED" ELSE "ROTATING_GRACE"
           exp == IF now + 1 <= MaxTime THEN now + 1 ELSE MaxTime
       IN /\ keyState[nextVer] = "UNUSED"
          /\ currentActive' = nextVer
          /\ keyState' = [keyState EXCEPT ![prevVer] = prevNewState, ![nextVer] = "ACTIVE"]
          /\ graceExpiry' = [graceExpiry EXCEPT ![prevVer] = exp]
          /\ UNCHANGED <<now, verifiedEvents>>

\* Explicitly revoke a rotating/active version
RevokeVersion(v) ==
    /\ v \in 1..MaxVersion
    /\ keyState[v] \in {"ACTIVE", "ROTATING_GRACE"}
    /\ keyState' = [keyState EXCEPT ![v] = "REVOKED"]
    /\ UNCHANGED <<graceExpiry, currentActive, now, verifiedEvents>>

\* Verify an operation signed by key version v
VerifySignature(v) ==
    /\ v \in 1..MaxVersion
    /\ keyState[v] # "UNUSED"
    /\ keyState[v] # "REVOKED"
    /\ (keyState[v] = "ACTIVE" \/ (keyState[v] = "ROTATING_GRACE" /\ now < graceExpiry[v]))
    /\ verifiedEvents' = verifiedEvents \cup {
            [ver |-> v, stateAtEval |-> keyState[v], expiredGrace |-> (now >= graceExpiry[v])]
       }
    /\ UNCHANGED <<keyState, graceExpiry, currentActive, now>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<keyState, graceExpiry, currentActive, verifiedEvents>>

Next ==
    \/ (\E r \in BOOLEAN : RotateKey(r))
    \/ (\E v \in 1..MaxVersion : RevokeVersion(v))
    \/ (\E v \in 1..MaxVersion : VerifySignature(v))
    \/ Tick

Spec == Init /\ [][Next]_vars

\* Single-active version policy invariant: at most one version is ACTIVE
Inv_SingleActiveKey ==
    Cardinality({v \in 1..MaxVersion : keyState[v] = "ACTIVE"}) <= 1

\* Revoked key versions never verify operations
Inv_RevokedNeverVerifies ==
    \A e \in verifiedEvents : e.stateAtEval # "REVOKED"

\* Grace-period tokens never verify after grace expiry
Inv_GraceBounded ==
    \A e \in verifiedEvents : e.stateAtEval = "ROTATING_GRACE" => ~e.expiredGrace

\* Current active pointer consistency (either ACTIVE or explicitly revoked)
Inv_LookupConsistent ==
    keyState[currentActive] \in {"ACTIVE", "REVOKED"}

Safety ==
    /\ TypeOK
    /\ Inv_SingleActiveKey
    /\ Inv_RevokedNeverVerifies
    /\ Inv_GraceBounded
    /\ Inv_LookupConsistent

=============================================================================

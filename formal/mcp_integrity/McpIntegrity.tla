----------------------------- MODULE McpIntegrity -----------------------------
(*
  Formal specification of AegisMesh MCP Tool Descriptor Integrity State Machine.
  Models canonical descriptor registration (PINNED), tool-poisoning / schema drift
  mutations, quarantine containment, and fail-closed RPC authorization.
*)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Descriptors     \* e.g., {"d_clean", "d_poisoned", "d_reordered_keys"}

VARIABLES
    pinnedCanonicalHash,
    manifestStatus,     \* "PINNED" | "QUARANTINED"
    liveDescriptor,
    evalHistory         \* Set of [obsHash, pinnedAtEval, statusAtEval, decision, alertRaised]

vars == <<pinnedCanonicalHash, manifestStatus, liveDescriptor, evalHistory>>

\* Canonical hash invariant: JSON key reordering maps to identical canonical digest
CanonicalHash(desc) ==
    IF desc = "d_reordered_keys" THEN "h_clean"
    ELSE IF desc = "d_clean" THEN "h_clean"
    ELSE "h_poisoned"

TypeOK ==
    /\ manifestStatus \in {"PINNED", "QUARANTINED"}
    /\ liveDescriptor \in Descriptors

Init ==
    /\ pinnedCanonicalHash = "h_clean"
    /\ manifestStatus = "PINNED"
    /\ liveDescriptor = "d_clean"
    /\ evalHistory = {}

\* External MCP server mutates live tool description / inputSchema (rug pull)
MutateLiveDescriptor(d) ==
    /\ d \in Descriptors
    /\ liveDescriptor' = d
    /\ UNCHANGED <<pinnedCanonicalHash, manifestStatus, evalHistory>>

\* Quarantine pinned manifest after alert
QuarantineManifest ==
    /\ manifestStatus = "PINNED"
    /\ manifestStatus' = "QUARANTINED"
    /\ UNCHANGED <<pinnedCanonicalHash, liveDescriptor, evalHistory>>

\* Re-pin updated descriptor only via explicit operator registration
AdminRepinClean ==
    /\ pinnedCanonicalHash' = CanonicalHash("d_clean")
    /\ manifestStatus' = "PINNED"
    /\ UNCHANGED <<liveDescriptor, evalHistory>>

\* Evaluate tools/call against pinned canonical descriptor hash
EvaluateToolCall ==
    LET obsHash == CanonicalHash(liveDescriptor)
        ok == (obsHash = pinnedCanonicalHash /\ manifestStatus = "PINNED")
        rec == [
            obsHash |-> obsHash,
            pinnedAtEval |-> pinnedCanonicalHash,
            statusAtEval |-> manifestStatus,
            decision |-> IF ok THEN "ALLOW" ELSE "DENY_MCP_DESCRIPTOR_DRIFT",
            alertRaised |-> ~ok
        ]
    IN /\ evalHistory' = evalHistory \cup {rec}
       /\ UNCHANGED <<pinnedCanonicalHash, manifestStatus, liveDescriptor>>

Next ==
    \/ (\E d \in Descriptors : MutateLiveDescriptor(d))
    \/ QuarantineManifest
    \/ AdminRepinClean
    \/ EvaluateToolCall

Spec == Init /\ [][Next]_vars

\* An ALLOW evaluation requires exact canonical hash match AND PINNED status
Inv_AllowImpliesPinnedAndMatch ==
    \A ev \in evalHistory :
        ev.decision = "ALLOW" =>
            (ev.obsHash = ev.pinnedAtEval /\ ev.statusAtEval = "PINNED")

\* Descriptor drift never returns ALLOW and always raises an alert
Inv_DriftAlwaysBlocked ==
    \A ev \in evalHistory :
        ev.obsHash # ev.pinnedAtEval =>
            (ev.decision = "DENY_MCP_DESCRIPTOR_DRIFT" /\ ev.alertRaised = TRUE)

\* Quarantined manifest never authorizes ALLOW
Inv_QuarantineFailClosed ==
    \A ev \in evalHistory :
        ev.statusAtEval = "QUARANTINED" => ev.decision # "ALLOW"

Safety ==
    /\ TypeOK
    /\ Inv_AllowImpliesPinnedAndMatch
    /\ Inv_DriftAlwaysBlocked
    /\ Inv_QuarantineFailClosed

=============================================================================

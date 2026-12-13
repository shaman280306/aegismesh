"use client";

import React from "react";

const TONE_CLASSES: Record<string, string> = {
  ALLOW: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  EXECUTED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  ACTIVE: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  APPROVED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  PINNED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  COMPLETED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  VALID: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  VERIFIED_INTERNAL: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  TRUSTED_PRINCIPAL: "bg-steelPlatinum/10 text-steelPlatinum border-steelPlatinum/30",
  HUMAN_APPROVED: "bg-amberGold/15 text-amberGold border-amberGold/40",
  UNTRUSTED_EXTERNAL: "bg-amberGold/10 text-amberGold border-amberGold/30",
  TAINTED_INJECTION: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REQUIRE_APPROVAL: "bg-amberGold/15 text-amberGold border-amberGold/40",
  PENDING_APPROVAL: "bg-amberGold/15 text-amberGold border-amberGold/40",
  PENDING: "bg-amberGold/15 text-amberGold border-amberGold/40",
  COMPROMISED_CONTAINED: "bg-amberGold/10 text-amberGold border-amberGold/30",
  HIGH: "bg-amberGold/15 text-amberGold border-amberGold/40",
  MEDIUM: "bg-steelPlatinum/10 text-steelPlatinum border-borderSubtle",
  LOW: "bg-slateElevated text-steelMuted border-borderSubtle",
  DENY: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  BLOCKED_BY_POLICY: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REJECTED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REVOKED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  QUARANTINED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  POISON_QUARANTINED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  EXTERNAL_UNVERIFIED: "bg-amberGold/15 text-amberGold border-amberGold/40",
  VERIFIED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  ENFORCED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  REJECTED_BAD_SIG: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REJECTED_REPLAY_SEQ: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REJECTED_REVOKED_SENDER: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  DENY_TAINTED_MEMORY_WRITE: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  ROTATING_GRACE: "bg-amberGold/15 text-amberGold border-amberGold/40",
  PREVENTED_BY_WHAT_IF: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  ATTESTED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  NON_COMPLIANT: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  CRITICAL: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  TAMPERED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  PASS: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  PASSED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  VERIFIED_PASS: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  BOUNDED_MODELS_PASSED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  KILLED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  CONTAINED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  FAIL: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  FAILED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  SURVIVED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REGRESSION_OR_DEFECT: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  STALE_INVALIDATED: "bg-amberGold/15 text-amberGold border-amberGold/40",
  INCONCLUSIVE: "bg-amberGold/15 text-amberGold border-amberGold/40",
  NOT_TESTED: "bg-slateElevated text-steelMuted border-borderSubtle",
  NOT_APPLICABLE: "bg-slateElevated text-steelMuted border-borderSubtle",
  PENDING_HUMAN_REVIEW: "bg-amberGold/15 text-amberGold border-amberGold/40",
  APPROVED_ACTIVATED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  ROLLED_BACK: "bg-slateElevated text-steelMuted border-borderSubtle",
  BREACHED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  PAUSE_TASK: "bg-amberGold/15 text-amberGold border-amberGold/40",
  QUARANTINE_AGENT: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  TRUNCATION_DETECTED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  ROLLBACK_DETECTED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  SPLIT_VIEW_DETECTED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  AEGISMESH_FULL: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  UNPROTECTED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
};

export function StatusBadge({ label }: { label: string }) {
  const cls =
    TONE_CLASSES[label?.toUpperCase()] ||
    "bg-slateElevated text-steelMuted border-borderSubtle";
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-medium border ${cls}`}
    >
      {label}
    </span>
  );
}

"use client";

import React from "react";

const TONE_CLASSES: Record<string, string> = {
  ALLOW: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  EXECUTED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  ACTIVE: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  COMPLETED: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  VALID: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  VERIFIED_INTERNAL: "bg-emeraldVerified/10 text-emeraldVerified border-emeraldVerified/30",
  TRUSTED_PRINCIPAL: "bg-cyanAccent/10 text-cyanAccent border-cyanAccent/30",
  HUMAN_APPROVED: "bg-cyanAccent/10 text-cyanAccent border-cyanAccent/30",
  UNTRUSTED_EXTERNAL: "bg-amberTaint/10 text-amberTaint border-amberTaint/30",
  TAINTED_INJECTION: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REQUIRE_APPROVAL: "bg-amberTaint/10 text-amberTaint border-amberTaint/30",
  PENDING_APPROVAL: "bg-amberTaint/10 text-amberTaint border-amberTaint/30",
  COMPROMISED_CONTAINED: "bg-amberTaint/10 text-amberTaint border-amberTaint/30",
  HIGH: "bg-amberTaint/10 text-amberTaint border-amberTaint/30",
  DENY: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  BLOCKED_BY_POLICY: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REJECTED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  REVOKED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  CRITICAL: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
  TAMPERED: "bg-crimsonBlocked/15 text-crimsonBlocked border-crimsonBlocked/40",
};

export function StatusBadge({ label }: { label: string }) {
  const cls =
    TONE_CLASSES[label?.toUpperCase()] ||
    "bg-slateElevated text-slate-300 border-borderSubtle";
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-medium border ${cls}`}
    >
      {label}
    </span>
  );
}

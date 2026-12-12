"use client";

import React from "react";
import { KeyRound, ShieldCheck, ShieldAlert, X } from "lucide-react";
import { StatusBadge } from "@/components/layout/StatusBadge";

export interface ProofDrawerPayload {
  title: string;
  kind: "DECISION" | "DELEGATION" | "EFFECT";
  statusBadge?: string;
  signatureValid?: boolean | null;
  capabilityPayload?: Record<string, unknown> | null;
  beforeHash?: string | null;
  afterHash?: string | null;
  stateMutated?: boolean | null;
  provenanceLabels?: string[];
  raw: Record<string, unknown>;
}

export function ProofInspectorDrawer({
  proof,
  onClose,
}: {
  proof: ProofDrawerPayload | null;
  onClose: () => void;
}) {
  if (!proof) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-xs" onClick={onClose}>
      <div
        className="w-full max-w-lg h-full bg-slatePanel border-l border-borderSubtle p-6 overflow-y-auto shadow-2xl space-y-5"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b border-borderSubtle pb-4">
          <div>
            <div className="text-[10px] font-mono uppercase tracking-wider text-amberGold">
              Cryptographic Proof Inspector
            </div>
            <h3 className="text-sm font-semibold text-steelPlatinum mt-1">{proof.title}</h3>
          </div>
          <button onClick={onClose} className="text-steelMuted hover:text-steelPlatinum p-1">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {proof.statusBadge && <StatusBadge label={proof.statusBadge} />}
          {typeof proof.signatureValid === "boolean" && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-borderSubtle bg-obsidian text-[11px] font-mono">
              {proof.signatureValid ? (
                <>
                  <ShieldCheck className="h-3.5 w-3.5 text-emeraldVerified" />
                  <span className="text-emeraldVerified">Ed25519 Signature: VALID</span>
                </>
              ) : (
                <>
                  <ShieldAlert className="h-3.5 w-3.5 text-crimsonBlocked" />
                  <span className="text-crimsonBlocked">Ed25519 Signature: INVALID</span>
                </>
              )}
            </span>
          )}
        </div>

        {proof.provenanceLabels && proof.provenanceLabels.length > 0 && (
          <div className="rounded-lg border border-borderSubtle bg-obsidian p-3.5 space-y-2">
            <div className="text-[11px] font-mono text-steelMuted">PROVENANCE LINEAGE BREADCRUMBS</div>
            <div className="flex flex-wrap items-center gap-1.5">
              {proof.provenanceLabels.map((lbl, idx) => (
                <React.Fragment key={idx}>
                  <StatusBadge label={lbl} />
                  {idx < proof.provenanceLabels!.length - 1 && (
                    <span className="text-steelMuted font-mono text-xs">→</span>
                  )}
                </React.Fragment>
              ))}
            </div>
          </div>
        )}

        {(proof.beforeHash || proof.afterHash) && (
          <div className="rounded-lg border border-borderSubtle bg-obsidian p-3.5 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono text-steelMuted">SHA-256 STATE EFFECT COMPARISON</span>
              {typeof proof.stateMutated === "boolean" && (
                <StatusBadge label={proof.stateMutated ? "MUTATED" : "INTACT"} />
              )}
            </div>
            <div className="space-y-2 text-[11px] font-mono">
              <div className="p-2 rounded bg-slatePanel border border-borderSubtle break-all">
                <div className="text-[10px] text-steelMuted mb-0.5">before_state_hash</div>
                <div className="text-steelPlatinum">{proof.beforeHash}</div>
              </div>
              <div className="p-2 rounded bg-slatePanel border border-borderSubtle break-all">
                <div className="text-[10px] text-steelMuted mb-0.5">after_state_hash</div>
                <div className={proof.stateMutated ? "text-amberGold" : "text-emeraldVerified"}>
                  {proof.afterHash}
                </div>
              </div>
            </div>
          </div>
        )}

        {proof.capabilityPayload && (
          <div className="rounded-lg border border-borderSubtle bg-obsidian p-3.5 space-y-2">
            <div className="flex items-center gap-1.5 text-[11px] font-mono text-amberGold">
              <KeyRound className="h-3.5 w-3.5" />
              <span>CANONICAL CAPABILITY PAYLOAD</span>
            </div>
            <pre className="text-[11px] font-mono text-steelPlatinum overflow-x-auto whitespace-pre-wrap break-all">
              {JSON.stringify(proof.capabilityPayload, null, 2)}
            </pre>
          </div>
        )}

        <div className="rounded-lg border border-borderSubtle bg-obsidian p-3.5 space-y-2">
          <div className="text-[11px] font-mono text-steelMuted">FULL CRYPTOGRAPHIC & AUDIT RECORD</div>
          <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">
            {JSON.stringify(proof.raw, null, 2)}
          </pre>
        </div>
      </div>
    </div>
  );
}

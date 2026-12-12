"use client";

import React, { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AuditIntegrityReport, EffectItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { ProofDrawerPayload, ProofInspectorDrawer } from "@/components/ui/ProofInspectorDrawer";

export default function EventsLedgerPage() {
  const { workspace } = useWorkspace();
  const [effects, setEffects] = useState<EffectItem[]>([]);
  const [integrity, setIntegrity] = useState<AuditIntegrityReport | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [selectedProof, setSelectedProof] = useState<ProofDrawerPayload | null>(null);

  useEffect(() => {
    if (!workspace) return;
    api.listEffects(workspace.organization.id).then(setEffects).catch(() => setEffects([]));
  }, [workspace]);

  async function verifyChain() {
    if (!workspace) return;
    setVerifying(true);
    try {
      setIntegrity(await api.verifyAuditIntegrity(workspace.organization.id));
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">Tamper-Evident Effect & Audit Ledger</h1>
          <p className="text-xs text-steelMuted">
            Click any effect record to compare SHA-256 before/after state hashes and state diffs.
          </p>
        </div>
        <button
          onClick={() => void verifyChain()}
          disabled={verifying || !workspace}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-emeraldVerified/15 hover:bg-emeraldVerified/25 border border-emeraldVerified/40 text-emeraldVerified text-xs font-medium disabled:opacity-50"
        >
          <ShieldCheck className="h-4 w-4" />
          <span>{verifying ? "Verifying SHA-256 Chain..." : "Verify SHA-256 Hash Chain"}</span>
        </button>
      </div>

      {integrity && (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
          <div className="flex items-center gap-3 text-xs">
            <StatusBadge label={integrity.valid ? "VALID" : "TAMPERED"} />
            <span className="font-mono text-steelPlatinum">
              Total Chained Records Verified: {integrity.total_records}
            </span>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-2">
            {integrity.tables.map((t) => (
              <div key={t.table} className="rounded border border-borderSubtle bg-obsidian p-2.5 text-[11px] font-mono">
                <div className="text-steelPlatinum">{t.table}</div>
                <div className="text-emeraldVerified mt-0.5">
                  {t.verified_records}/{t.total_records} valid
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian text-[11px] font-mono text-steelMuted border-b border-borderSubtle">
            <tr>
              <th className="px-4 py-3">Resource URI</th>
              <th className="px-4 py-3">Mutated?</th>
              <th className="px-4 py-3">Before State Hash</th>
              <th className="px-4 py-3">After State Hash</th>
              <th className="px-4 py-3">Ledger Chain Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle/70">
            {effects.map((e) => (
              <tr
                key={e.id}
                onClick={() =>
                  setSelectedProof({
                    title: `Effect Proof: ${e.resource_uri}`,
                    kind: "EFFECT",
                    statusBadge: e.state_mutated ? "MUTATED" : "INTACT",
                    beforeHash: e.before_state_hash,
                    afterHash: e.after_state_hash,
                    stateMutated: e.state_mutated,
                    raw: e as unknown as Record<string, unknown>,
                  })
                }
                className="cursor-pointer hover:bg-slateElevated/70 transition-colors"
              >
                <td className="px-4 py-3 font-mono text-steelPlatinum">{e.resource_uri}</td>
                <td className="px-4 py-3">
                  <StatusBadge label={e.state_mutated ? "MUTATED" : "INTACT"} />
                </td>
                <td className="px-4 py-3 font-mono text-[11px] text-steelMuted">{e.before_state_hash.slice(0, 16)}...</td>
                <td className="px-4 py-3 font-mono text-[11px] text-steelMuted">{e.after_state_hash.slice(0, 16)}...</td>
                <td className="px-4 py-3 font-mono text-[11px] text-amberGold">{e.record_hash.slice(0, 16)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <ProofInspectorDrawer proof={selectedProof} onClose={() => setSelectedProof(null)} />
    </div>
  );
}

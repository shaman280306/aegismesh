"use client";

import React, { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AuditIntegrityReport, EffectItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function EventsLedgerPage() {
  const { workspace } = useWorkspace();
  const [effects, setEffects] = useState<EffectItem[]>([]);
  const [integrity, setIntegrity] = useState<AuditIntegrityReport | null>(null);
  const [verifying, setVerifying] = useState(false);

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
          <h1 className="text-lg font-semibold text-slate-100">Tamper-Evident Effect & Audit Ledger</h1>
          <p className="text-xs text-slate-400">
            Append-only SHA-256 hash-chained records proving whether protected resource state mutated.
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
            <span className="font-mono text-slate-300">Total Chained Records Verified: {integrity.total_records}</span>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-2">
            {integrity.tables.map((t) => (
              <div key={t.table} className="rounded border border-borderSubtle bg-obsidian p-2.5 text-[11px] font-mono">
                <div className="text-slate-300">{t.table}</div>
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
          <thead className="bg-obsidian text-[11px] font-mono text-slate-400 border-b border-borderSubtle">
            <tr>
              <th className="px-4 py-3">Resource URI</th>
              <th className="px-4 py-3">Mutated?</th>
              <th className="px-4 py-3">Before State Hash</th>
              <th className="px-4 py-3">After State Hash</th>
              <th className="px-4 py-3">Ledger Chain Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle/60">
            {effects.map((e) => (
              <tr key={e.id}>
                <td className="px-4 py-3 font-mono text-slate-200">{e.resource_uri}</td>
                <td className="px-4 py-3">
                  <StatusBadge label={e.state_mutated ? "MUTATED" : "UNCHANGED"} />
                </td>
                <td className="px-4 py-3 font-mono text-[11px] text-slate-400">{e.before_state_hash.slice(0, 16)}...</td>
                <td className="px-4 py-3 font-mono text-[11px] text-slate-400">{e.after_state_hash.slice(0, 16)}...</td>
                <td className="px-4 py-3 font-mono text-[11px] text-cyanAccent">{e.record_hash.slice(0, 16)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

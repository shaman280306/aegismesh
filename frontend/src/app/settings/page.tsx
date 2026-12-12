"use client";

import React, { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AuditIntegrityReport } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function SettingsPage() {
  const { workspace, health } = useWorkspace();
  const [integrity, setIntegrity] = useState<AuditIntegrityReport | null>(null);

  async function checkIntegrity() {
    if (!workspace) return;
    setIntegrity(await api.verifyAuditIntegrity(workspace.organization.id));
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-lg font-semibold text-slate-100">Tenant Isolation & Audit Integrity Settings</h1>
        <p className="text-xs text-slate-400">Workspace tenant metadata, control plane status, and cryptographic audit verification.</p>
      </div>

      {workspace && (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-2 text-xs">
          <div className="font-mono text-slate-400">ORGANIZATION ID: <span className="text-slate-200">{workspace.organization.id}</span></div>
          <div className="font-mono text-slate-400">ORGANIZATION SLUG: <span className="text-slate-200">{workspace.organization.slug}</span></div>
          <div className="font-mono text-slate-400">PRINCIPAL USER: <span className="text-slate-200">{workspace.user.email} ({workspace.user.role})</span></div>
          <div className="font-mono text-slate-400">ACTIVE POLICY: <span className="text-cyanAccent">{workspace.active_policy.name} v{workspace.active_policy.version}</span></div>
          {health && (
            <div className="font-mono text-slate-400">
              DATABASE: <span className="text-emeraldVerified">{health.database}</span>
            </div>
          )}
        </div>
      )}

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Cryptographic Audit Ledger Check</h2>
            <p className="text-xs text-slate-400">Recomputes SHA-256 hash chains across all 4 append-only tables.</p>
          </div>
          <button
            onClick={() => void checkIntegrity()}
            disabled={!workspace}
            className="inline-flex items-center gap-2 px-4 py-2 rounded bg-emeraldVerified/15 border border-emeraldVerified/40 text-emeraldVerified text-xs font-medium hover:bg-emeraldVerified/25"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>Run Full Integrity Audit</span>
          </button>
        </div>

        {integrity && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-xs">
              <StatusBadge label={integrity.valid ? "VALID" : "TAMPERED"} />
              <span className="font-mono text-slate-300">Verified {integrity.total_records} records</span>
            </div>
            <pre className="rounded border border-borderSubtle bg-obsidian p-3 text-[11px] font-mono text-slate-300 overflow-x-auto">
              {JSON.stringify(integrity, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}

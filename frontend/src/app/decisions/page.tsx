"use client";

import React, { useEffect, useState } from "react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { DecisionItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { ProofDrawerPayload, ProofInspectorDrawer } from "@/components/ui/ProofInspectorDrawer";

export default function DecisionsPage() {
  const { workspace } = useWorkspace();
  const [decisions, setDecisions] = useState<DecisionItem[]>([]);
  const [filterDecision, setFilterDecision] = useState<string>("");
  const [selectedProof, setSelectedProof] = useState<ProofDrawerPayload | null>(null);

  useEffect(() => {
    if (!workspace) return;
    api
      .listDecisions(workspace.organization.id, filterDecision || undefined)
      .then(setDecisions)
      .catch(() => setDecisions([]));
  }, [workspace, filterDecision]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">Authorization Decision Explorer</h1>
          <p className="text-xs text-steelMuted">
            Click any policy evaluation row to inspect its cryptographic proof, taint lineage, and SHA-256 ledger digest.
          </p>
        </div>
        <select
          value={filterDecision}
          onChange={(e) => setFilterDecision(e.target.value)}
          className="rounded border border-borderSubtle bg-slatePanel px-3 py-1.5 text-xs font-mono text-steelPlatinum"
        >
          <option value="">ALL DECISIONS</option>
          <option value="ALLOW">ALLOW</option>
          <option value="DENY">DENY</option>
          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
        </select>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian text-[11px] font-mono text-steelMuted border-b border-borderSubtle">
            <tr>
              <th className="px-4 py-3">Decision</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Resource</th>
              <th className="px-4 py-3">Reason Code</th>
              <th className="px-4 py-3">Latency</th>
              <th className="px-4 py-3">Record Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle/70">
            {decisions.map((d) => (
              <tr
                key={d.id}
                onClick={() =>
                  setSelectedProof({
                    title: `${d.action.toUpperCase()} → ${d.resource}`,
                    kind: "DECISION",
                    statusBadge: d.decision,
                    provenanceLabels: Array.isArray(d.provenance_summary?.labels_observed)
                      ? (d.provenance_summary.labels_observed as string[])
                      : [],
                    raw: d as unknown as Record<string, unknown>,
                  })
                }
                className="cursor-pointer hover:bg-slateElevated/70 transition-colors"
              >
                <td className="px-4 py-3">
                  <StatusBadge label={d.decision} />
                </td>
                <td className="px-4 py-3 font-mono text-steelPlatinum">{d.action}</td>
                <td className="px-4 py-3 font-mono text-steelMuted">{d.resource}</td>
                <td className="px-4 py-3 font-mono text-[11px] text-amberGold">{d.reason_code}</td>
                <td className="px-4 py-3 font-mono text-steelMuted">{d.latency_ms.toFixed(2)} ms</td>
                <td className="px-4 py-3 font-mono text-[11px] text-steelMuted">{d.record_hash.slice(0, 14)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <ProofInspectorDrawer proof={selectedProof} onClose={() => setSelectedProof(null)} />
    </div>
  );
}

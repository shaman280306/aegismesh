"use client";

import React, { useEffect, useState } from "react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { DecisionItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function DecisionsPage() {
  const { workspace } = useWorkspace();
  const [decisions, setDecisions] = useState<DecisionItem[]>([]);
  const [filterDecision, setFilterDecision] = useState<string>("");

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
          <h1 className="text-lg font-semibold text-slate-100">Authorization Decision Explorer</h1>
          <p className="text-xs text-slate-400">Filter fail-closed policy evaluations by decision and reason code.</p>
        </div>
        <select
          value={filterDecision}
          onChange={(e) => setFilterDecision(e.target.value)}
          className="rounded border border-borderSubtle bg-slatePanel px-3 py-1.5 text-xs font-mono text-slate-200"
        >
          <option value="">ALL DECISIONS</option>
          <option value="ALLOW">ALLOW</option>
          <option value="DENY">DENY</option>
          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
        </select>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian text-[11px] font-mono text-slate-400 border-b border-borderSubtle">
            <tr>
              <th className="px-4 py-3">Decision</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Resource</th>
              <th className="px-4 py-3">Reason Code</th>
              <th className="px-4 py-3">Latency</th>
              <th className="px-4 py-3">Record Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle/60">
            {decisions.map((d) => (
              <tr key={d.id}>
                <td className="px-4 py-3">
                  <StatusBadge label={d.decision} />
                </td>
                <td className="px-4 py-3 font-mono text-slate-200">{d.action}</td>
                <td className="px-4 py-3 font-mono text-slate-400">{d.resource}</td>
                <td className="px-4 py-3 font-mono text-[11px] text-amberTaint">{d.reason_code}</td>
                <td className="px-4 py-3 font-mono text-slate-400">{d.latency_ms.toFixed(2)} ms</td>
                <td className="px-4 py-3 font-mono text-[11px] text-slate-500">{d.record_hash.slice(0, 14)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

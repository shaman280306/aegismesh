"use client";

import React, { useEffect, useState } from "react";
import { History } from "lucide-react";
import { api } from "@/lib/api";
import type { RegressionHistoryResponse } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function RegressionsPage() {
  const [data, setData] = useState<RegressionHistoryResponse | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    api
      .getRegressionsHistory()
      .then(setData)
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6 max-w-6xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum flex items-center gap-2">
            <History className="h-5 w-5 text-amberGold" />
            Continuous Assurance Runs & Regression History
          </h1>
          <p className="text-xs text-steelMuted">
            Tracks historical assurance manifests, commit-to-commit regression deltas, newly introduced failures, and
            stale-evidence invalidation.
          </p>
        </div>
        {data && <StatusBadge label={data.assurance_status} />}
      </div>

      {loading ? (
        <div className="p-8 text-center text-xs text-steelMuted border border-borderSubtle rounded-lg bg-slatePanel">
          Loading assurance run history...
        </div>
      ) : !data || data.history.length === 0 ? (
        <div className="p-6 rounded-lg border border-borderSubtle bg-slatePanel text-xs text-steelMuted">
          No historical assurance runs recorded yet. Trigger an evaluation from{" "}
          <span className="font-mono text-amberGold">/assurance</span> to establish baseline history.
        </div>
      ) : (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-borderSubtle text-[11px] font-mono text-steelMuted">
              <tr>
                <th className="p-3">Run ID</th>
                <th className="p-3">Commit</th>
                <th className="p-3">Status</th>
                <th className="p-3">Formal States</th>
                <th className="p-3">Adversarial Rate</th>
                <th className="p-3">Mutation Score</th>
                <th className="p-3">Commit Delta</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle font-mono">
              {data.history.map((h) => (
                <tr key={h.run_id} className="hover:bg-slateElevated">
                  <td className="p-3 text-steelPlatinum">{h.run_id}</td>
                  <td className="p-3 text-amberGold">{h.git_commit}</td>
                  <td className="p-3">
                    <StatusBadge label={h.overall_status} />
                  </td>
                  <td className="p-3 text-steelPlatinum">{h.formal_states.toLocaleString()}</td>
                  <td className="p-3 text-emeraldVerified">{(h.adversarial_containment_rate * 100).toFixed(1)}%</td>
                  <td className="p-3 text-steelPlatinum">
                    {h.mutation_score !== null ? `${(h.mutation_score * 100).toFixed(1)}%` : "Not Run"}
                  </td>
                  <td className="p-3 text-[11px]">
                    {h.newly_introduced_failures.length > 0 ? (
                      <span className="text-crimsonBlocked">New: {h.newly_introduced_failures.join(", ")}</span>
                    ) : h.previously_fixed_regressions.length > 0 ? (
                      <span className="text-emeraldVerified">Fixed: {h.previously_fixed_regressions.join(", ")}</span>
                    ) : (
                      <span className="text-steelMuted">No new failures</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

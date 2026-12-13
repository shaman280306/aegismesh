"use client";

import React, { useEffect, useState } from "react";
import { FlaskConical } from "lucide-react";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function V6ResearchPage() {
  const [data, setData] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    api
      .getV6ResearchExperiments()
      .then(setData)
      .finally(() => setLoading(false));
  }, []);

  const regimes = (data?.regimes as Array<Record<string, unknown>>) || [];
  const mutDetails = (data?.mutation_details as Record<string, unknown>) || null;
  const mutants = (mutDetails?.mutants as Array<Record<string, unknown>>) || [];
  const limitations = (data?.limitations as string[]) || [];

  return (
    <div className="space-y-6 max-w-6xl">
      <div>
        <h1 className="text-lg font-semibold text-steelPlatinum flex items-center gap-2">
          <FlaskConical className="h-5 w-5 text-amberGold" />
          V6 Empirical Assurance Research Evaluation
        </h1>
        <p className="text-xs text-steelMuted">
          {String(
            data?.research_question ||
              "Empirical comparison of formal invariants, property testing, mutation testing, and continuous regression gates."
          )}
        </p>
      </div>

      {loading ? (
        <div className="p-8 text-center text-xs text-steelMuted border border-borderSubtle rounded-lg bg-slatePanel">
          Loading V6 evaluation benchmark dataset...
        </div>
      ) : data?.status === "NOT_RUN" ? (
        <div className="p-6 rounded-lg border border-borderSubtle bg-slatePanel text-xs text-steelMuted">
          {String(data.message)}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[10px] text-steelMuted">SAMPLE TRIALS</div>
              <div className="text-lg font-semibold text-steelPlatinum">{String(data?.sample_size_trials ?? 0)}</div>
            </div>
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[10px] text-steelMuted">BASE SEED</div>
              <div className="text-lg font-semibold text-amberGold">{String(data?.base_seed ?? 42)}</div>
            </div>
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[10px] text-steelMuted">MUTATION SCORE</div>
              <div className="text-lg font-semibold text-emeraldVerified">
                {mutDetails ? `${(Number(mutDetails.mutation_score) * 100).toFixed(1)}%` : "N/A"}
              </div>
            </div>
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[10px] text-steelMuted">KILLED / TOTAL MUTANTS</div>
              <div className="text-lg font-semibold text-steelPlatinum">
                {mutDetails ? `${mutDetails.killed_mutants}/${mutDetails.total_mutants}` : "N/A"}
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
            <div className="text-xs font-semibold text-steelPlatinum">Assurance Regime Comparison</div>
            <div className="space-y-2">
              {regimes.map((r, i) => (
                <div key={i} className="p-3 rounded bg-slateElevated border border-borderSubtle text-xs flex flex-col gap-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-amberGold">{String(r.regime)}</span>
                    {r.defects_detected_of_6 !== null && r.defects_detected_of_6 !== undefined && (
                      <span className="font-mono text-emeraldVerified">
                        Taxonomy Caught: {String(r.defects_detected_of_6)}/6
                      </span>
                    )}
                  </div>
                  <div className="text-steelMuted">{String(r.invariant_coverage_description)}</div>
                </div>
              ))}
            </div>
          </div>

          {mutants.length > 0 && (
            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
              <div className="text-xs font-semibold text-steelPlatinum">Measured Mutation Testing Results</div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-borderSubtle font-mono text-[11px] text-steelMuted">
                    <tr>
                      <th className="py-2 pr-3">Mutant</th>
                      <th className="py-2 pr-3">Module</th>
                      <th className="py-2 pr-3">Injected Defect</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-borderSubtle">
                    {mutants.map((m) => (
                      <tr key={String(m.mutant_id)}>
                        <td className="py-2 pr-3 font-mono text-amberGold">{String(m.mutant_id)}</td>
                        <td className="py-2 pr-3 font-mono text-[11px] text-steelMuted">{String(m.module)}</td>
                        <td className="py-2 pr-3 text-steelPlatinum">{String(m.description)}</td>
                        <td className="py-2 pr-3">
                          <StatusBadge label={String(m.status)} />
                        </td>
                        <td className="py-2 font-mono text-steelMuted">{String(m.elapsed_ms)} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {limitations.length > 0 && (
            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 text-xs space-y-1">
              <div className="font-mono text-amberGold font-semibold">METHODOLOGICAL LIMITATIONS</div>
              <ul className="list-disc pl-5 text-steelMuted space-y-0.5">
                {limitations.map((l, idx) => (
                  <li key={idx}>{l}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </div>
  );
}

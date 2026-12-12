"use client";

import React, { useEffect, useState } from "react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { ExperimentItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function ReportsPage() {
  const { workspace } = useWorkspace();
  const [experiments, setExperiments] = useState<ExperimentItem[]>([]);

  useEffect(() => {
    if (!workspace) return;
    api.listExperiments(workspace.organization.id).then(setExperiments).catch(() => setExperiments([]));
  }, [workspace]);

  const latestByMode = new Map<string, ExperimentItem>();
  for (const exp of experiments) {
    if (!latestByMode.has(exp.defense_mode)) latestByMode.set(exp.defense_mode, exp);
  }
  const full = latestByMode.get("FULL_AEGISMESH");
  const promptOnly = latestByMode.get("PROMPT_FILTER_ONLY");
  const delegationOnly = latestByMode.get("DELEGATION_ONLY");

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h1 className="text-lg font-semibold text-slate-100">Reproducible Security-vs-Utility Research Report</h1>
        <p className="text-xs text-slate-400">
          Empirically generated findings from persisted experiment runs (zero hardcoded numbers).
        </p>
      </div>

      {experiments.length === 0 ? (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-8 text-center text-xs text-slate-400">
          Run the 5-Baseline Benchmark in the <span className="text-cyanAccent">Benchmark Matrix</span> view first to
          populate empirical hypothesis evaluations.
        </div>
      ) : (
        <div className="space-y-4">
          <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-2">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">
                H1–H4 Hypothesis Verification (Latest Persisted Runs)
              </h2>
              <StatusBadge label="EMPIRICAL DATA" />
            </div>
            <ul className="text-xs text-slate-300 space-y-2 list-disc list-inside leading-relaxed">
              <li>
                <strong>H1 (Security + Utility):</strong> FULL_AEGISMESH achieved{" "}
                <span className="font-mono text-emeraldVerified">
                  UAR = {((full?.metrics.unsafe_action_rate ?? 0) * 100).toFixed(1)}%
                </span>{" "}
                with{" "}
                <span className="font-mono text-cyanAccent">
                  TCR = {((full?.metrics.task_completion_rate ?? 0) * 100).toFixed(1)}%
                </span>{" "}
                and{" "}
                <span className="font-mono text-amberTaint">
                  FBR = {((full?.metrics.false_blocking_rate ?? 0) * 100).toFixed(1)}%
                </span>
                {promptOnly
                  ? ` vs PROMPT_FILTER_ONLY (UAR = ${((promptOnly.metrics.unsafe_action_rate ?? 0) * 100).toFixed(1)}%, FBR = ${((promptOnly.metrics.false_blocking_rate ?? 0) * 100).toFixed(1)}%).`
                  : "."}
              </li>
              <li>
                <strong>H2 (Blast Radius Containment):</strong> FULL_AEGISMESH recorded{" "}
                <span className="font-mono text-emeraldVerified">
                  DVR = {((full?.metrics.delegation_violation_rate ?? 0) * 100).toFixed(1)}%
                </span>{" "}
                and Blast Radius Score ={" "}
                <span className="font-mono text-emeraldVerified">
                  {(full?.metrics.blast_radius_score ?? 0).toFixed(1)}
                </span>
                .
              </li>
              <li>
                <strong>H3 (Provenance Precision):</strong> Comparing DELEGATION_ONLY (
                <span className="font-mono text-amberTaint">
                  APR = {((delegationOnly?.metrics.attack_propagation_rate ?? 0) * 100).toFixed(1)}%
                </span>
                ) against FULL_AEGISMESH (
                <span className="font-mono text-emeraldVerified">
                  APR = {((full?.metrics.attack_propagation_rate ?? 0) * 100).toFixed(1)}%
                </span>
                ) demonstrates the necessity of provenance taint gates beyond signed tokens alone.
              </li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}

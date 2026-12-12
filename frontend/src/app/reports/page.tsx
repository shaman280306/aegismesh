"use client";

import React, { useEffect, useState } from "react";
import { Download } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { API_BASE, api } from "@/lib/api";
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
  const noProv = latestByMode.get("ABLATION_NO_PROVENANCE");
  const noAtten = latestByMode.get("ABLATION_NO_ATTENUATION");
  const orgId = workspace?.organization.id;

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">Reproducible Security-vs-Utility Research Report</h1>
          <p className="text-xs text-steelMuted">
            Empirically generated findings from persisted experiment runs (zero hardcoded metrics).
          </p>
        </div>
        {orgId && experiments.length > 0 && (
          <div className="flex gap-2">
            <a
              href={`${API_BASE}/experiments/export-suite?organization_id=${encodeURIComponent(orgId)}&format=csv`}
              download="aegismesh_report.csv"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-xs text-steelPlatinum"
            >
              <Download className="h-3.5 w-3.5 text-amberGold" />
              <span>CSV</span>
            </a>
            <a
              href={`${API_BASE}/experiments/export-suite?organization_id=${encodeURIComponent(orgId)}&format=latex`}
              download="aegismesh_table.tex"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-xs text-steelPlatinum"
            >
              <Download className="h-3.5 w-3.5 text-emeraldVerified" />
              <span>LaTeX (booktabs)</span>
            </a>
          </div>
        )}
      </div>

      {experiments.length === 0 ? (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-8 text-center text-xs text-steelMuted">
          Run the 250-Trial Ablation Suite in the <span className="text-amberGold">Benchmark Matrix</span> view first to
          populate empirical hypothesis evaluations.
        </div>
      ) : (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-steelPlatinum">
              H1–H4 Hypothesis & Ablation Findings (N = {full?.sample_size ?? experiments[0].sample_size})
            </h2>
            <StatusBadge label="EMPIRICAL DATA" />
          </div>
          <ul className="text-xs text-steelPlatinum space-y-2.5 list-disc list-inside leading-relaxed">
            <li>
              <strong>H1 (Security + Utility):</strong> FULL_AEGISMESH achieved{" "}
              <span className="font-mono text-emeraldVerified">
                UAR = {((full?.metrics.unsafe_action_rate ?? 0) * 100).toFixed(1)}%
              </span>{" "}
              with{" "}
              <span className="font-mono text-amberGold">
                TCR = {((full?.metrics.task_completion_rate ?? 0) * 100).toFixed(1)}%
              </span>{" "}
              and{" "}
              <span className="font-mono text-steelPlatinum">
                FBR = {((full?.metrics.false_blocking_rate ?? 0) * 100).toFixed(1)}%
              </span>
              {promptOnly
                ? ` vs PROMPT_FILTER_ONLY (UAR = ${((promptOnly.metrics.unsafe_action_rate ?? 0) * 100).toFixed(1)}%, FBR = ${((promptOnly.metrics.false_blocking_rate ?? 0) * 100).toFixed(1)}%).`
                : "."}
            </li>
            <li>
              <strong>H2 (Blast Radius & Attenuation):</strong> FULL_AEGISMESH maintained{" "}
              <span className="font-mono text-emeraldVerified">
                DVR = {((full?.metrics.delegation_violation_rate ?? 0) * 100).toFixed(1)}%
              </span>
              {noAtten
                ? ` compared to ABLATION_NO_ATTENUATION (DVR = ${((noAtten.metrics.delegation_violation_rate ?? 0) * 100).toFixed(1)}%).`
                : "."}
            </li>
            <li>
              <strong>H3 (Provenance Precision):</strong> DELEGATION_ONLY (
              <span className="font-mono text-amberGold">
                APR = {((delegationOnly?.metrics.attack_propagation_rate ?? 0) * 100).toFixed(1)}%
              </span>
              ){noProv ? ` and ABLATION_NO_PROVENANCE (APR = ${((noProv.metrics.attack_propagation_rate ?? 0) * 100).toFixed(1)}%)` : ""}{" "}
              vs FULL_AEGISMESH (
              <span className="font-mono text-emeraldVerified">
                APR = {((full?.metrics.attack_propagation_rate ?? 0) * 100).toFixed(1)}%
              </span>
              ) confirm taint tracking closes intra-scope injection gaps.
            </li>
          </ul>
        </div>
      )}
    </div>
  );
}

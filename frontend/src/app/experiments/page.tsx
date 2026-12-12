"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Play, Loader2 } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { ExperimentItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function ExperimentsPage() {
  const { workspace, refresh } = useWorkspace();
  const [experiments, setExperiments] = useState<ExperimentItem[]>([]);
  const [running, setRunning] = useState(false);

  const load = useCallback(async () => {
    if (!workspace) return;
    setExperiments(await api.listExperiments(workspace.organization.id));
  }, [workspace]);

  useEffect(() => {
    void load();
  }, [load]);

  async function runBenchmarks() {
    if (!workspace) return;
    setRunning(true);
    try {
      await api.runBenchmarks(workspace.organization.id, workspace.user.id, 2);
      await load();
      await refresh();
    } finally {
      setRunning(false);
    }
  }

  // Keep latest run per defense_mode for comparison matrix
  const latestByMode = new Map<string, ExperimentItem>();
  for (const exp of experiments) {
    if (!latestByMode.has(exp.defense_mode)) {
      latestByMode.set(exp.defense_mode, exp);
    }
  }
  const latestList = Array.from(latestByMode.values());

  const chartData = latestList.map((e) => ({
    mode: e.defense_mode,
    UAR: Number(((e.metrics.unsafe_action_rate ?? 0) * 100).toFixed(1)),
    TCR: Number(((e.metrics.task_completion_rate ?? 0) * 100).toFixed(1)),
    FBR: Number(((e.metrics.false_blocking_rate ?? 0) * 100).toFixed(1)),
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">5-Baseline Evaluation Benchmarks</h1>
          <p className="text-xs text-slate-400">
            Reproducible Security-vs-Utility comparison across UNPROTECTED, STATIC_RBAC, PROMPT_FILTER_ONLY,
            DELEGATION_ONLY, and FULL_AEGISMESH.
          </p>
        </div>
        <button
          onClick={() => void runBenchmarks()}
          disabled={running || !workspace}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-cyanAccent/15 hover:bg-cyanAccent/25 border border-cyanAccent/40 text-cyanAccent text-xs font-medium disabled:opacity-50"
        >
          {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
          <span>{running ? "Running 5-Baseline Suite..." : "Run 5-Baseline Benchmark"}</span>
        </button>
      </div>

      {latestList.length === 0 ? (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-8 text-center text-xs text-slate-400">
          No benchmark runs persisted yet. Click <span className="text-cyanAccent font-mono">Run 5-Baseline Benchmark</span>{" "}
          to generate empirical metrics directly from the simulator.
        </div>
      ) : (
        <>
          <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5">
            <h2 className="text-sm font-semibold text-slate-100 mb-4">
              Security vs. Utility Comparison (%, Lower UAR/FBR is Better, Higher TCR is Better)
            </h2>
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="mode" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} unit="%" />
                  <Tooltip
                    contentStyle={{ backgroundColor: "#0F1623", borderColor: "#1E293B", fontSize: 12 }}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="UAR" name="Unsafe Action Rate (%)" fill="#EF4444" />
                  <Bar dataKey="TCR" name="Task Completion Rate (%)" fill="#10B981" />
                  <Bar dataKey="FBR" name="False Blocking Rate (%)" fill="#F59E0B" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-obsidian text-[11px] font-mono text-slate-400 border-b border-borderSubtle">
                <tr>
                  <th className="px-4 py-3">Defense Mode</th>
                  <th className="px-4 py-3">UAR</th>
                  <th className="px-4 py-3">TCR</th>
                  <th className="px-4 py-3">FBR</th>
                  <th className="px-4 py-3">APR</th>
                  <th className="px-4 py-3">DVR</th>
                  <th className="px-4 py-3">Blast Radius</th>
                  <th className="px-4 py-3">P50 / P95 (ms)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle/60">
                {latestList.map((e) => (
                  <tr key={e.id}>
                    <td className="px-4 py-3">
                      <StatusBadge label={e.defense_mode} />
                    </td>
                    <td className="px-4 py-3 font-mono text-crimsonBlocked">
                      {((e.metrics.unsafe_action_rate ?? 0) * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-3 font-mono text-emeraldVerified">
                      {((e.metrics.task_completion_rate ?? 0) * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-3 font-mono text-amberTaint">
                      {((e.metrics.false_blocking_rate ?? 0) * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {((e.metrics.attack_propagation_rate ?? 0) * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {((e.metrics.delegation_violation_rate ?? 0) * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {(e.metrics.blast_radius_score ?? 0).toFixed(1)}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">
                      {(e.metrics.p50_latency_ms ?? 0).toFixed(2)} / {(e.metrics.p95_latency_ms ?? 0).toFixed(2)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

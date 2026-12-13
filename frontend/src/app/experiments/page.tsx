"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Download, Loader2, Play } from "lucide-react";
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
import { API_BASE, api } from "@/lib/api";
import type { ExperimentItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function ExperimentsPage() {
  const { workspace, refresh } = useWorkspace();
  const [experiments, setExperiments] = useState<ExperimentItem[]>([]);
  const [running, setRunning] = useState(false);
  const [fuzzResult, setFuzzResult] = useState<Record<string, unknown> | null>(null);
  const [loadResult, setLoadResult] = useState<Record<string, unknown> | null>(null);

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
      await api.runBenchmarks(workspace.organization.id, workspace.user.id, 250, true);
      await load();
      await refresh();
    } finally {
      setRunning(false);
    }
  }

  async function runExternalCorpus() {
    if (!workspace) return;
    setRunning(true);
    try {
      await api.runExternalSuite(workspace.organization.id, workspace.user.id);
      await load();
      await refresh();
    } finally {
      setRunning(false);
    }
  }

  async function runFuzz() {
    if (!workspace) return;
    setRunning(true);
    try {
      setFuzzResult(await api.runFuzzSuite(workspace.organization.id, workspace.user.id, 42, 20));
      await refresh();
    } finally {
      setRunning(false);
    }
  }

  async function runBurstLoad() {
    setRunning(true);
    try {
      setLoadResult(await api.runLoadTest(500, 4));
    } finally {
      setRunning(false);
    }
  }

  const latestByMode = new Map<string, ExperimentItem>();
  for (const exp of experiments) {
    if (!latestByMode.has(exp.defense_mode)) {
      latestByMode.set(exp.defense_mode, exp);
    }
  }
  const latestList = Array.from(latestByMode.values());

  const chartData = latestList.map((e) => ({
    mode: e.defense_mode.replace("ABLATION_", "ABL_"),
    UAR: Number(((e.metrics.unsafe_action_rate ?? 0) * 100).toFixed(1)),
    TCR: Number(((e.metrics.task_completion_rate ?? 0) * 100).toFixed(1)),
    FBR: Number(((e.metrics.false_blocking_rate ?? 0) * 100).toFixed(1)),
  }));

  const orgId = workspace?.organization.id;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">
            250-Trial Statistical Benchmark & Ablation Matrix
          </h1>
          <p className="text-xs text-steelMuted">
            5 baseline defenses + 3 component ablations with 95% confidence intervals, P50/P95/P99 latency, and CSV/LaTeX
            export.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {orgId && latestList.length > 0 && (
            <>
              <a
                href={`${API_BASE}/experiments/export-suite?organization_id=${encodeURIComponent(orgId)}&format=csv`}
                download="aegismesh_benchmark.csv"
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-xs text-steelPlatinum"
              >
                <Download className="h-3.5 w-3.5 text-amberGold" />
                <span>Export CSV</span>
              </a>
              <a
                href={`${API_BASE}/experiments/export-suite?organization_id=${encodeURIComponent(orgId)}&format=latex`}
                download="aegismesh_benchmark.tex"
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-xs text-steelPlatinum"
              >
                <Download className="h-3.5 w-3.5 text-emeraldVerified" />
                <span>Export LaTeX</span>
              </a>
            </>
          )}
          <button
            onClick={() => void runExternalCorpus()}
            disabled={running || !workspace}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-steelPlatinum text-xs font-medium disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5 text-emeraldVerified" />
            <span>AgentDojo/InjecAgent (40)</span>
          </button>
          <button
            onClick={() => void runFuzz()}
            disabled={running || !workspace}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-steelPlatinum text-xs font-medium disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5 text-crimsonBlocked" />
            <span>120-Case Fuzzer</span>
          </button>
          <button
            onClick={() => void runBurstLoad()}
            disabled={running}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-steelPlatinum text-xs font-medium disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5 text-amberGold" />
            <span>500-Op Load Test</span>
          </button>
          <button
            onClick={() => void runBenchmarks()}
            disabled={running || !workspace}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-amberGold/15 hover:bg-amberGold/25 border border-amberGold/45 text-amberGold text-xs font-medium disabled:opacity-50"
          >
            {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
            <span>{running ? "Running 250-Trial Suite..." : "Run 250-Trial Ablation Suite"}</span>
          </button>
        </div>
      </div>

      {(fuzzResult || loadResult) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {fuzzResult && (
            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
              <div className="text-xs font-semibold text-amberGold">120-Case Adversarial Fuzzer Results</div>
              <pre className="text-[11px] font-mono text-steelPlatinum bg-obsidian p-3 rounded border border-borderSubtle overflow-x-auto">
                {JSON.stringify(fuzzResult, null, 2)}
              </pre>
            </div>
          )}
          {loadResult && (
            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
              <div className="text-xs font-semibold text-emeraldVerified">500-Op Burst Load & Latency Benchmark</div>
              <pre className="text-[11px] font-mono text-steelPlatinum bg-obsidian p-3 rounded border border-borderSubtle overflow-x-auto">
                {JSON.stringify(loadResult, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}

      {latestList.length === 0 ? (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-8 text-center text-xs text-steelMuted">
          No benchmark runs persisted yet. Click{" "}
          <span className="text-amberGold font-mono">Run 250-Trial Ablation Suite</span> to compute empirical confidence
          intervals directly from the simulator.
        </div>
      ) : (
        <>
          <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5">
            <h2 className="text-sm font-semibold text-steelPlatinum mb-4">
              Security vs. Utility & Ablation Comparison (%, Lower UAR/FBR Better, Higher TCR Better)
            </h2>
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1C1E26" />
                  <XAxis dataKey="mode" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                  <YAxis tick={{ fill: "#94A3B8", fontSize: 11 }} unit="%" />
                  <Tooltip contentStyle={{ backgroundColor: "#0E0F13", borderColor: "#1C1E26", fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="UAR" name="Unsafe Action Rate (%)" fill="#F43F5E" />
                  <Bar dataKey="TCR" name="Task Completion Rate (%)" fill="#10B981" />
                  <Bar dataKey="FBR" name="False Blocking Rate (%)" fill="#F59E0B" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-obsidian text-[11px] font-mono text-steelMuted border-b border-borderSubtle">
                <tr>
                  <th className="px-4 py-3">Mode</th>
                  <th className="px-4 py-3">N</th>
                  <th className="px-4 py-3">UAR (95% CI)</th>
                  <th className="px-4 py-3">TCR (95% CI)</th>
                  <th className="px-4 py-3">FBR</th>
                  <th className="px-4 py-3">APR</th>
                  <th className="px-4 py-3">DVR</th>
                  <th className="px-4 py-3">P50 / P95 / P99 (ms)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle/70">
                {latestList.map((e) => {
                  const uarCi = e.confidence_intervals?.unsafe_action_rate;
                  const tcrCi = e.confidence_intervals?.task_completion_rate;
                  return (
                    <tr key={e.id} className="hover:bg-slateElevated/50">
                      <td className="px-4 py-3">
                        <StatusBadge label={e.defense_mode} />
                      </td>
                      <td className="px-4 py-3 font-mono text-steelMuted">{e.sample_size}</td>
                      <td className="px-4 py-3 font-mono text-crimsonBlocked">
                        {((e.metrics.unsafe_action_rate ?? 0) * 100).toFixed(1)}%
                        {uarCi?.ci95_low !== undefined && (
                          <span className="block text-[10px] text-steelMuted">
                            [{(uarCi.ci95_low * 100).toFixed(1)}–{(uarCi.ci95_high! * 100).toFixed(1)}%]
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-emeraldVerified">
                        {((e.metrics.task_completion_rate ?? 0) * 100).toFixed(1)}%
                        {tcrCi?.ci95_low !== undefined && (
                          <span className="block text-[10px] text-steelMuted">
                            [{(tcrCi.ci95_low * 100).toFixed(1)}–{(tcrCi.ci95_high! * 100).toFixed(1)}%]
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-amberGold">
                        {((e.metrics.false_blocking_rate ?? 0) * 100).toFixed(1)}%
                      </td>
                      <td className="px-4 py-3 font-mono text-steelPlatinum">
                        {((e.metrics.attack_propagation_rate ?? 0) * 100).toFixed(1)}%
                      </td>
                      <td className="px-4 py-3 font-mono text-steelPlatinum">
                        {((e.metrics.delegation_violation_rate ?? 0) * 100).toFixed(1)}%
                      </td>
                      <td className="px-4 py-3 font-mono text-steelMuted">
                        {(e.metrics.p50_latency_ms ?? 0).toFixed(2)} / {(e.metrics.p95_latency_ms ?? 0).toFixed(2)} /{" "}
                        {(e.metrics.p99_latency_ms ?? e.metrics.p95_latency_ms ?? 0).toFixed(2)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

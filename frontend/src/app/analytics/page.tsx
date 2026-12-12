"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Sparkles, Loader2 } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AnalyticsReport } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function AnalyticsPage() {
  const { workspace } = useWorkspace();
  const [report, setReport] = useState<AnalyticsReport | null>(null);
  const [training, setTraining] = useState(false);

  const load = useCallback(async () => {
    if (!workspace) return;
    setReport(await api.getAnomalies(workspace.organization.id));
  }, [workspace]);

  useEffect(() => {
    void load();
  }, [load]);

  async function train() {
    if (!workspace) return;
    setTraining(true);
    try {
      setReport(await api.trainAnomalyBaseline(workspace.organization.id));
    } finally {
      setTraining(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Behavioral ML Anomaly Detection (CPU)</h1>
          <p className="text-xs text-slate-400">
            Isolation Forest & Random Forest advisory scoring. ML never overrides deterministic PolicyEngine decisions.
          </p>
        </div>
        <button
          onClick={() => void train()}
          disabled={training || !workspace}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-cyanAccent/15 hover:bg-cyanAccent/25 border border-cyanAccent/40 text-cyanAccent text-xs font-medium disabled:opacity-50"
        >
          {training ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
          <span>{training ? "Training CPU Models..." : "Train & Evaluate Baselines"}</span>
        </button>
      </div>

      {report && report.status !== "TRAINED" && (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-6 text-xs text-slate-300">
          <div className="font-semibold text-amberTaint mb-1">{report.status}</div>
          <p className="text-slate-400">{report.message}</p>
        </div>
      )}

      {report && report.status === "TRAINED" && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {report.isolation_forest && (
              <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
                <div className="text-xs font-semibold text-slate-100">Isolation Forest (Unsupervised)</div>
                <div className="grid grid-cols-4 gap-2 text-xs font-mono">
                  <div className="bg-obsidian p-2 rounded border border-borderSubtle">
                    <div className="text-[10px] text-slate-500">PRECISION</div>
                    <div className="text-cyanAccent">{report.isolation_forest.precision}</div>
                  </div>
                  <div className="bg-obsidian p-2 rounded border border-borderSubtle">
                    <div className="text-[10px] text-slate-500">RECALL</div>
                    <div className="text-emeraldVerified">{report.isolation_forest.recall}</div>
                  </div>
                  <div className="bg-obsidian p-2 rounded border border-borderSubtle">
                    <div className="text-[10px] text-slate-500">F1</div>
                    <div className="text-slate-200">{report.isolation_forest.f1}</div>
                  </div>
                  <div className="bg-obsidian p-2 rounded border border-borderSubtle">
                    <div className="text-[10px] text-slate-500">ROC-AUC</div>
                    <div className="text-slate-200">{report.isolation_forest.roc_auc ?? "N/A"}</div>
                  </div>
                </div>
              </div>
            )}

            {report.random_forest && (
              <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
                <div className="text-xs font-semibold text-slate-100">Random Forest (Supervised)</div>
                <div className="grid grid-cols-4 gap-2 text-xs font-mono">
                  <div className="bg-obsidian p-2 rounded border border-borderSubtle">
                    <div className="text-[10px] text-slate-500">PRECISION</div>
                    <div className="text-cyanAccent">{report.random_forest.precision}</div>
                  </div>
                  <div className="bg-obsidian p-2 rounded border border-borderSubtle">
                    <div className="text-[10px] text-slate-500">RECALL</div>
                    <div className="text-emeraldVerified">{report.random_forest.recall}</div>
                  </div>
                  <div className="bg-obsidian p-2 rounded border border-borderSubtle">
                    <div className="text-[10px] text-slate-500">F1</div>
                    <div className="text-slate-200">{report.random_forest.f1}</div>
                  </div>
                  <div className="bg-obsidian p-2 rounded border border-borderSubtle">
                    <div className="text-[10px] text-slate-500">ROC-AUC</div>
                    <div className="text-slate-200">{report.random_forest.roc_auc ?? "N/A"}</div>
                  </div>
                </div>
              </div>
            )}
          </div>

          {report.feature_importances && report.feature_importances.length > 0 && (
            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5">
              <h2 className="text-sm font-semibold text-slate-100 mb-3">Feature Explainability Weights</h2>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={report.feature_importances} layout="vertical" margin={{ left: 160 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis type="number" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                    <YAxis dataKey="feature" type="category" tick={{ fill: "#cbd5e1", fontSize: 11 }} width={150} />
                    <Tooltip contentStyle={{ backgroundColor: "#0F1623", borderColor: "#1E293B", fontSize: 12 }} />
                    <Bar dataKey="importance" fill="#06B6D4" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-obsidian text-[11px] font-mono text-slate-400 border-b border-borderSubtle">
                <tr>
                  <th className="px-4 py-3">Agent</th>
                  <th className="px-4 py-3">Task</th>
                  <th className="px-4 py-3">Anomaly Score</th>
                  <th className="px-4 py-3">Flagged</th>
                  <th className="px-4 py-3">Denied Ratio</th>
                  <th className="px-4 py-3">Untrusted Ratio</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle/60">
                {report.anomalies.map((a, idx) => (
                  <tr key={idx}>
                    <td className="px-4 py-3 font-mono text-slate-200">{a.agent_name}</td>
                    <td className="px-4 py-3 text-slate-400">{a.task_title}</td>
                    <td className="px-4 py-3 font-mono text-cyanAccent">{a.anomaly_score.toFixed(4)}</td>
                    <td className="px-4 py-3">
                      <StatusBadge label={a.flagged_anomalous ? "ANOMALOUS" : "NORMAL"} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">{a.features.denied_action_ratio}</td>
                    <td className="px-4 py-3 font-mono text-slate-300">{a.features.untrusted_provenance_ratio}</td>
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

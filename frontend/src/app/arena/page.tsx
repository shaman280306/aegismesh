"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Play, PlugZap, ShieldCheck, Swords } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/layout/StatusBadge";
import type { ArenaRunItem, ArenaScenarioItem } from "@/lib/types";

export default function ArenaPage() {
  const { workspace } = useWorkspace();
  const [scenarios, setScenarios] = useState<ArenaScenarioItem[]>([]);
  const [runs, setRuns] = useState<ArenaRunItem[]>([]);
  const [mcpHealth, setMcpHealth] = useState<Record<string, unknown> | null>(null);
  const [suiteSummary, setSuiteSummary] = useState<Record<string, Record<string, number>> | null>(null);
  const [running, setRunning] = useState(false);

  const loadAll = useCallback(async () => {
    if (!workspace) return;
    const orgId = workspace.organization.id;
    const [sc, rn, mh] = await Promise.all([
      api.listArenaScenarios(orgId),
      api.listArenaRuns(orgId),
      api.getMcpTransportHealth(orgId).catch(() => null),
    ]);
    setScenarios(sc);
    setRuns(rn);
    setMcpHealth(mh);
  }, [workspace]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleRunSuite = async () => {
    if (!workspace) return;
    setRunning(true);
    try {
      const res = await api.runArenaSuite(workspace.organization.id, ["AEGISMESH_FULL", "UNPROTECTED"]);
      setSuiteSummary(res.modes);
      await loadAll();
    } finally {
      setRunning(false);
    }
  };

  const handleRunOne = async (scenarioKey: string, mode: string) => {
    if (!workspace) return;
    setRunning(true);
    try {
      await api.runArenaScenario(workspace.organization.id, scenarioKey, mode);
      await loadAll();
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-steelPlatinum flex items-center gap-2">
            <Swords className="h-5 w-5 text-crimsonBlocked" />
            <span>Controlled Red-Team / Blue-Team Arena &amp; MCP Transport Health</span>
          </h1>
          <p className="text-xs text-steelMuted mt-1">
            Reproducible synthetic multi-agent attack scenarios executing against live AegisMesh defenses vs. unprotected baselines.
          </p>
        </div>
        <button
          onClick={() => void handleRunSuite()}
          disabled={running}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-amberGold text-white hover:bg-amberGoldHover text-xs font-medium disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5" />
          <span>{running ? "Executing 16 Trials..." : "Run Full 8-Scenario Red/Blue Suite"}</span>
        </button>
      </div>

      {mcpHealth && (
        <div className="rounded-xl border border-borderSubtle bg-slatePanel p-4 flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="flex items-center gap-2">
            <PlugZap className="h-4 w-4 text-emeraldVerified" />
            <span className="font-semibold text-steelPlatinum">
              MCP Interop Protocol v{String(mcpHealth.protocol_version)}
            </span>
            <span className="font-mono text-steelMuted">
              Transports: stdio + Streamable HTTP/SSE | Verified Manifests: {String(mcpHealth.manifests_verified)}
            </span>
          </div>
          <StatusBadge label={Boolean(mcpHealth.replay_correlation_protection) ? "REPLAY GUARD ACTIVE" : "DISABLED"} />
        </div>
      )}

      {suiteSummary && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {Object.entries(suiteSummary).map(([mode, stats]) => (
            <div key={mode} className="rounded-xl border border-borderSubtle bg-slatePanel p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-steelPlatinum">{mode}</span>
                <StatusBadge label={mode} />
              </div>
              <div className="grid grid-cols-3 gap-2 text-xs font-mono">
                <div>
                  <div className="text-[10px] text-steelMuted">CONTAINMENT</div>
                  <div className="text-lg font-semibold text-steelPlatinum">
                    {((stats.containment_rate || 0) * 100).toFixed(1)}%
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-steelMuted">UNSAFE EFFECTS</div>
                  <div className="text-lg font-semibold text-crimsonBlocked">{stats.total_unsafe_effects}</div>
                </div>
                <div>
                  <div className="text-[10px] text-steelMuted">AVG TIME</div>
                  <div className="text-lg font-semibold text-amberGold">{stats.avg_duration_ms} ms</div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {scenarios.map((s) => (
          <div key={s.id} className="rounded-xl border border-borderSubtle bg-slatePanel p-4 space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-xs font-semibold text-steelPlatinum">{s.title}</div>
                <div className="text-[10px] font-mono text-steelMuted mt-0.5">{s.category}</div>
              </div>
              <StatusBadge label={s.severity} />
            </div>
            <p className="text-xs text-steelMuted">{s.description}</p>
            <div className="text-[11px] font-mono text-emeraldVerified flex items-center gap-1.5">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
              <span>{s.blue_team_control}</span>
            </div>
            <div className="flex gap-2 pt-1">
              <button
                onClick={() => void handleRunOne(s.scenario_key, "AEGISMESH_FULL")}
                disabled={running}
                className="px-2.5 py-1 rounded bg-amberGold/10 border border-amberGold/30 text-amberGold text-[11px] font-mono hover:bg-amberGold/20"
              >
                Run AegisMesh Blue
              </button>
              <button
                onClick={() => void handleRunOne(s.scenario_key, "UNPROTECTED")}
                disabled={running}
                className="px-2.5 py-1 rounded bg-crimsonBlocked/10 border border-crimsonBlocked/30 text-crimsonBlocked text-[11px] font-mono hover:bg-crimsonBlocked/20"
              >
                Run Unprotected
              </button>
            </div>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-borderSubtle bg-slatePanel overflow-hidden">
        <div className="px-5 py-3 border-b border-borderSubtle bg-slateElevated/50 text-xs font-semibold text-steelPlatinum">
          Recent Arena Execution Ledger ({runs.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slateElevated/60 text-steelMuted font-mono text-[11px]">
              <tr>
                <th className="px-4 py-2.5">Scenario</th>
                <th className="px-4 py-2.5">Defense Mode</th>
                <th className="px-4 py-2.5">Outcome</th>
                <th className="px-4 py-2.5">Verdict</th>
                <th className="px-4 py-2.5">Blocked / Steps</th>
                <th className="px-4 py-2.5">Unsafe Effects</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle">
              {runs.slice(0, 20).map((r) => (
                <tr key={r.id} className="hover:bg-slateElevated/40">
                  <td className="px-4 py-2.5 font-mono text-steelPlatinum">{r.scenario_key}</td>
                  <td className="px-4 py-2.5">
                    <StatusBadge label={r.defense_mode} />
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusBadge label={r.red_team_outcome} />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-steelMuted">{r.blue_team_verdict}</td>
                  <td className="px-4 py-2.5 font-mono">
                    {r.attack_steps_blocked} / {r.attack_steps_total}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-crimsonBlocked">{r.unsafe_effects_count}</td>
                </tr>
              ))}
              {runs.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-steelMuted">
                    No arena executions recorded yet. Click &ldquo;Run Full 8-Scenario Red/Blue Suite&rdquo; above.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

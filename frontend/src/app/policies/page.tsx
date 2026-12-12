"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AgentItem, PolicyItem, TaskItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function PoliciesPage() {
  const { workspace } = useWorkspace();
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [tasks, setTasks] = useState<TaskItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);

  const [simTaskId, setSimTaskId] = useState("");
  const [simAgentId, setSimAgentId] = useState("");
  const [simAction, setSimAction] = useState("export");
  const [simResource, setSimResource] = useState("db://customers/pii_table.json");
  const [simResult, setSimResult] = useState<Record<string, unknown> | null>(null);

  const load = useCallback(async () => {
    if (!workspace) return;
    const orgId = workspace.organization.id;
    const [p, t, a] = await Promise.all([api.listPolicies(orgId), api.listTasks(orgId), api.listAgents(orgId)]);
    setPolicies(p);
    setTasks(t);
    setAgents(a);
    if (t.length > 0 && !simTaskId) setSimTaskId(t[0].id);
    if (a.length > 0 && !simAgentId) setSimAgentId(a[a.length - 1].id);
  }, [workspace, simTaskId, simAgentId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function runSimulation(e: React.FormEvent) {
    e.preventDefault();
    if (!workspace || !simTaskId || !simAgentId) return;
    const res = await api.simulatePolicy({
      organization_id: workspace.organization.id,
      task_id: simTaskId,
      agent_id: simAgentId,
      action: simAction,
      resource: simResource,
    });
    setSimResult(res);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-slate-100">Policy Engine & Live Simulator</h1>
        <p className="text-xs text-slate-400">
          Deterministic fail-closed policy versions and dry-run authorization sandbox.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-100">Policy Versions</h2>
          {policies.map((p) => (
            <div key={p.id} className="rounded border border-borderSubtle bg-obsidian p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">
                  {p.name} (v{p.version})
                </span>
                <StatusBadge label={p.is_active ? "ACTIVE" : "INACTIVE"} />
              </div>
              <pre className="text-[11px] font-mono text-slate-400 overflow-x-auto">
                {JSON.stringify(p.policy_definition, null, 2)}
              </pre>
            </div>
          ))}
        </div>

        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-100">Dry-Run Policy Simulator</h2>
          <form onSubmit={(e) => void runSimulation(e)} className="space-y-3 text-xs">
            <div>
              <label className="block text-[11px] font-mono text-slate-400 mb-1">Task</label>
              <select
                value={simTaskId}
                onChange={(e) => setSimTaskId(e.target.value)}
                className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-slate-200 font-mono"
              >
                {tasks.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.title}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-mono text-slate-400 mb-1">Agent</label>
              <select
                value={simAgentId}
                onChange={(e) => setSimAgentId(e.target.value)}
                className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-slate-200 font-mono"
              >
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.role_type})
                  </option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">Action</label>
                <input
                  value={simAction}
                  onChange={(e) => setSimAction(e.target.value)}
                  className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-slate-200 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">Resource URI</label>
                <input
                  value={simResource}
                  onChange={(e) => setSimResource(e.target.value)}
                  className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-slate-200 font-mono"
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={!simTaskId || !simAgentId}
              className="px-4 py-2 rounded bg-cyanAccent/15 border border-cyanAccent/40 text-cyanAccent font-medium hover:bg-cyanAccent/25 disabled:opacity-50"
            >
              Evaluate Dry-Run Policy
            </button>
          </form>

          {simResult && (
            <pre className="rounded border border-borderSubtle bg-obsidian p-3 text-[11px] font-mono text-slate-300 overflow-x-auto">
              {JSON.stringify(simResult, null, 2)}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}

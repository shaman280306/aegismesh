"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Network, RefreshCw, ShieldAlert } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/layout/StatusBadge";
import type { TemporalRuleItem, TemporalViolationItem, WorkflowBudgetResponse } from "@/lib/types";

export default function CompositionalPage() {
  const { workspace } = useWorkspace();
  const [rules, setRules] = useState<TemporalRuleItem[]>([]);
  const [violations, setViolations] = useState<TemporalViolationItem[]>([]);
  const [budgets, setBudgets] = useState<WorkflowBudgetResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    if (!workspace) return;
    setLoading(true);
    setErr(null);
    const orgId = workspace.organization.id;
    try {
      const [mRes, vRes, bRes] = await Promise.all([
        api.getTemporalMonitors(orgId),
        api.listCompositionalViolations(orgId),
        api.getWorkflowBudgets(orgId),
      ]);
      setRules(mRes.rules || []);
      setViolations(vRes || []);
      setBudgets(bRes);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load compositional monitor state");
    } finally {
      setLoading(false);
    }
  }, [workspace]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const consumptionRecords = budgets?.recent_consumption ?? budgets?.consumption_records ?? [];

  return (
    <div className="max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-steelPlatinum flex items-center gap-2">
            <Network className="h-5 w-5 text-amberGold" />
            <span>Compositional Security Monitor &amp; Shared Workflow Budgets</span>
          </h1>
          <p className="text-xs text-steelMuted mt-1">
            Finite-trace Linear Temporal Logic (LTL) detection for cross-agent staged exfiltration, loop bursts,
            approval binding, and atomic budget exhaustion.
          </p>
        </div>
        <button
          onClick={() => void loadAll()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-borderSubtle bg-slatePanel hover:border-amberGold/50 text-xs font-medium text-steelPlatinum"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin text-amberGold" : ""}`} />
          <span>Refresh Telemetry</span>
        </button>
      </div>

      {err && (
        <div className="p-3 rounded-lg border border-crimsonBlocked/40 bg-crimsonBlocked/10 text-xs text-crimsonBlocked">
          {err}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[10px] font-mono text-steelMuted">LTL INVARIANT RULES</div>
          <div className="text-2xl font-semibold text-steelPlatinum mt-1">{rules.length}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[10px] font-mono text-steelMuted">DETECTED VIOLATIONS</div>
          <div className="text-2xl font-semibold text-crimsonBlocked mt-1">{violations.length}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[10px] font-mono text-steelMuted">BUDGET POLICIES</div>
          <div className="text-2xl font-semibold text-steelPlatinum mt-1">{budgets?.policies?.length ?? 0}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[10px] font-mono text-steelMuted">BUDGET RECORDS</div>
          <div className="text-2xl font-semibold text-amberGold mt-1">{consumptionRecords.length}</div>
        </div>
      </div>

      <div className="rounded-xl border border-borderSubtle bg-slatePanel overflow-hidden">
        <div className="px-5 py-3 border-b border-borderSubtle bg-slateElevated/50 text-xs font-semibold text-steelPlatinum">
          Active Finite-Trace LTL Security Invariants
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slateElevated/60 text-steelMuted font-mono text-[11px]">
              <tr>
                <th className="px-4 py-2.5">Rule ID</th>
                <th className="px-4 py-2.5">Name</th>
                <th className="px-4 py-2.5">LTL Formula</th>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle">
              {rules.map((r) => (
                <tr key={r.id} className="hover:bg-slateElevated/40">
                  <td className="px-4 py-2.5 font-mono text-amberGold">{r.rule_id}</td>
                  <td className="px-4 py-2.5 font-medium text-steelPlatinum">{r.name}</td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-steelMuted">{r.ltl_formula}</td>
                  <td className="px-4 py-2.5">
                    <StatusBadge label={r.severity} />
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusBadge label={r.enforcement_action} />
                  </td>
                </tr>
              ))}
              {rules.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-steelMuted">
                    No temporal monitor rules loaded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl border border-borderSubtle bg-slatePanel overflow-hidden">
        <div className="px-5 py-3 border-b border-borderSubtle bg-slateElevated/50 flex items-center gap-2 text-xs font-semibold text-steelPlatinum">
          <ShieldAlert className="h-4 w-4 text-crimsonBlocked" />
          <span>Compositional Temporal Violations &amp; Containment Evidence</span>
        </div>
        <div className="divide-y divide-borderSubtle">
          {violations.map((v) => (
            <div key={v.id} className="p-4 flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1 max-w-3xl">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-semibold text-steelPlatinum">{v.rule_id}</span>
                  <StatusBadge label={v.severity} />
                  <StatusBadge label={v.enforcement_action} />
                </div>
                <p className="text-xs text-steelMuted">{v.explanation}</p>
                <div className="text-[11px] font-mono text-steelMuted">
                  Task: {v.task_id.slice(0, 12)} | Causal Events: {v.causal_chain_ids.length}
                </div>
              </div>
              <span className="text-[11px] font-mono text-steelMuted">
                {new Date(v.created_at).toLocaleString()}
              </span>
            </div>
          ))}
          {violations.length === 0 && (
            <div className="p-6 text-center text-xs text-steelMuted">
              No compositional violations recorded yet. Run the Red/Blue Arena or Attack Lab to generate multi-hop traces.
            </div>
          )}
        </div>
      </div>

      {budgets && Array.isArray(budgets.policies) && budgets.policies.length > 0 && (
        <div className="rounded-xl border border-borderSubtle bg-slatePanel overflow-hidden">
          <div className="px-5 py-3 border-b border-borderSubtle bg-slateElevated/50 text-xs font-semibold text-steelPlatinum">
            Active Cross-Agent Budget Envelopes &amp; Recent Consumptions ({consumptionRecords.length})
          </div>
          <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-4">
            {budgets.policies.map((p) => (
              <div key={p.id} className="rounded-lg border border-borderSubtle bg-obsidian/50 p-4 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-steelPlatinum">{p.name}</span>
                  <StatusBadge label={p.is_active ? "ACTIVE" : "INACTIVE"} />
                </div>
                <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px] text-steelMuted">
                  <span>Max Invocations: {p.max_total_invocations}</span>
                  <span>Max Depth: {p.max_delegation_depth}</span>
                  <span>Per-Agent Cap: {p.max_per_agent_operations}</span>
                  <span>Max Loops: {p.max_recursive_calls}</span>
                  <span>Resource Units: {p.max_resource_units}</span>
                  <span>Token Budget: {p.max_estimated_tokens}</span>
                </div>
              </div>
            ))}
          </div>
          {consumptionRecords.length > 0 && (
            <div className="border-t border-borderSubtle overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slateElevated/60 text-steelMuted font-mono text-[11px]">
                  <tr>
                    <th className="px-4 py-2">Action</th>
                    <th className="px-4 py-2">Resource</th>
                    <th className="px-4 py-2">Used / Depth</th>
                    <th className="px-4 py-2">Decision</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderSubtle">
                  {consumptionRecords.slice(0, 15).map((rec) => (
                    <tr key={rec.id}>
                      <td className="px-4 py-2 font-mono text-steelPlatinum">{rec.action}</td>
                      <td className="px-4 py-2 font-mono text-[11px] text-steelMuted">{rec.resource}</td>
                      <td className="px-4 py-2 font-mono text-[11px] text-steelMuted">
                        {rec.invocations_used} ops | depth {rec.delegation_depth_observed}
                      </td>
                      <td className="px-4 py-2">
                        <StatusBadge label={rec.decision} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

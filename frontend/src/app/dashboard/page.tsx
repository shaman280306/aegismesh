"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AgentItem, DecisionItem, DelegationPair, EffectItem, SecurityAlertItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { EmptyStateCTA } from "@/components/ui/EmptyStateCTA";

export default function DashboardPage() {
  const { workspace } = useWorkspace();
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [delegations, setDelegations] = useState<DelegationPair[]>([]);
  const [decisions, setDecisions] = useState<DecisionItem[]>([]);
  const [effects, setEffects] = useState<EffectItem[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlertItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!workspace) return;
    setLoading(true);
    setError(null);
    try {
      const orgId = workspace.organization.id;
      const [ag, del, dec, eff, al] = await Promise.all([
        api.listAgents(orgId),
        api.listDelegations(orgId),
        api.listDecisions(orgId),
        api.listEffects(orgId),
        api.listAlerts(orgId),
      ]);
      setAgents(ag);
      setDelegations(del);
      setDecisions(dec);
      setEffects(eff);
      setAlerts(al);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load dashboard telemetry");
    } finally {
      setLoading(false);
    }
  }, [workspace]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  if (loading) {
    return <div className="text-xs font-mono text-slate-400">Loading security command telemetry...</div>;
  }

  if (error) {
    return <div className="text-xs font-mono text-crimsonBlocked">Error: {error}</div>;
  }

  if (agents.length === 0 && decisions.length === 0) {
    return (
      <EmptyStateCTA
        title="No Multi-Agent Telemetry Recorded Yet"
        description="Execute the initial 4-agent controlled demonstration (Workflow A Benign + Workflow B Indirect Prompt Injection) to populate live DEAG telemetry, policy decisions, and SHA-256 effect proofs."
        onCompleted={loadData}
      />
    );
  }

  const activeDelegations = delegations.filter((d) => d.delegation.status === "ACTIVE").length;
  const blockedActions = decisions.filter((d) => d.decision === "DENY").length;
  const verifiedEffects = effects.length;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-slate-100">Security Command Dashboard</h1>
        <p className="text-xs text-slate-400">Live control plane metrics computed from append-only database records.</p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">REGISTERED AGENTS</div>
          <div className="text-2xl font-semibold text-slate-100 mt-1">{agents.length}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">ACTIVE DELEGATIONS</div>
          <div className="text-2xl font-semibold text-cyanAccent mt-1">{activeDelegations}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">POLICY EVALUATIONS</div>
          <div className="text-2xl font-semibold text-cobaltAccent mt-1">{decisions.length}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">BLOCKED ACTIONS</div>
          <div className="text-2xl font-semibold text-crimsonBlocked mt-1">{blockedActions}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">VERIFIED EFFECTS</div>
          <div className="text-2xl font-semibold text-emeraldVerified mt-1">{verifiedEffects}</div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <h2 className="text-sm font-semibold text-slate-100 mb-3">Recent Policy Decisions</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] font-mono text-slate-400 border-b border-borderSubtle">
                <tr>
                  <th className="py-2 pr-3">Decision</th>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">Resource</th>
                  <th className="py-2">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle/60">
                {decisions.slice(0, 10).map((d) => (
                  <tr key={d.id}>
                    <td className="py-2 pr-3">
                      <StatusBadge label={d.decision} />
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-200">{d.action}</td>
                    <td className="py-2 pr-3 font-mono text-slate-400 truncate max-w-[180px]">{d.resource}</td>
                    <td className="py-2 font-mono text-[11px] text-slate-300">{d.reason_code}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <h2 className="text-sm font-semibold text-slate-100 mb-3">Recent Security Alerts</h2>
          {alerts.length === 0 ? (
            <div className="text-xs text-slate-500 py-6 text-center">No security alerts raised yet.</div>
          ) : (
            <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
              {alerts.slice(0, 10).map((a) => (
                <div key={a.id} className="rounded border border-borderSubtle bg-obsidian p-3">
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <div className="flex items-center gap-2">
                      <StatusBadge label={a.severity} />
                      <span className="text-[11px] font-mono text-slate-300">{a.classification}</span>
                    </div>
                    <StatusBadge label={a.status} />
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">{a.description}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

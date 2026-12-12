"use client";

import React, { useEffect, useState } from "react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AgentItem, DelegationPair } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function DelegationsPage() {
  const { workspace } = useWorkspace();
  const [items, setItems] = useState<DelegationPair[]>([]);
  const [agents, setAgents] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!workspace) return;
    setLoading(true);
    Promise.all([api.listDelegations(workspace.organization.id), api.listAgents(workspace.organization.id)])
      .then(([dels, ags]) => {
        setItems(dels);
        const map: Record<string, string> = {};
        ags.forEach((a: AgentItem) => {
          map[a.id] = a.name;
        });
        setAgents(map);
      })
      .finally(() => setLoading(false));
  }, [workspace]);

  if (loading) return <div className="text-xs font-mono text-slate-400">Loading delegation chains...</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-slate-100">Delegation Chain Explorer</h1>
        <p className="text-xs text-slate-400">
          Inspect Ed25519-signed parent-to-child delegations, attenuated scopes, and blocked privilege escalations.
        </p>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian text-[11px] font-mono text-slate-400 border-b border-borderSubtle">
            <tr>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Parent → Child</th>
              <th className="px-4 py-3">Allowed Actions</th>
              <th className="px-4 py-3">Resource Scope</th>
              <th className="px-4 py-3">Nonce / Uses</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle/60">
            {items.map(({ delegation, capability }) => (
              <tr key={delegation.id}>
                <td className="px-4 py-3">
                  <StatusBadge label={delegation.status} />
                </td>
                <td className="px-4 py-3 font-mono text-slate-200">
                  {agents[delegation.parent_agent_id] || delegation.parent_agent_id.slice(0, 8)} →{" "}
                  {agents[delegation.child_agent_id] || delegation.child_agent_id.slice(0, 8)}
                </td>
                <td className="px-4 py-3 font-mono text-cyanAccent">
                  {capability ? capability.allowed_actions.join(", ") : delegation.rejection_reason || "—"}
                </td>
                <td className="px-4 py-3 font-mono text-slate-400">
                  {capability ? capability.allowed_resources.join(", ") : "—"}
                </td>
                <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                  {capability ? `${capability.uses_count}/${capability.max_uses} (${capability.nonce.slice(0, 10)}...)` : "N/A"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

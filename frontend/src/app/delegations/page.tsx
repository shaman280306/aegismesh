"use client";

import React, { useEffect, useState } from "react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AgentItem, DelegationPair } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { ProofDrawerPayload, ProofInspectorDrawer } from "@/components/ui/ProofInspectorDrawer";

export default function DelegationsPage() {
  const { workspace } = useWorkspace();
  const [items, setItems] = useState<DelegationPair[]>([]);
  const [agents, setAgents] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [selectedProof, setSelectedProof] = useState<ProofDrawerPayload | null>(null);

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

  if (loading) return <div className="text-xs font-mono text-steelMuted">Loading delegation chains...</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-steelPlatinum">Delegation Chain Explorer</h1>
        <p className="text-xs text-steelMuted">
          Click any delegation edge to inspect its Ed25519 signature and canonical capability payload.
        </p>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian text-[11px] font-mono text-steelMuted border-b border-borderSubtle">
            <tr>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Parent → Child</th>
              <th className="px-4 py-3">Allowed Actions</th>
              <th className="px-4 py-3">Resource Scope</th>
              <th className="px-4 py-3">Nonce / Uses</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle/70">
            {items.map(({ delegation, capability }) => (
              <tr
                key={delegation.id}
                onClick={() =>
                  setSelectedProof({
                    title: `${agents[delegation.parent_agent_id] || delegation.parent_agent_id.slice(0, 8)} → ${
                      agents[delegation.child_agent_id] || delegation.child_agent_id.slice(0, 8)
                    }`,
                    kind: "DELEGATION",
                    statusBadge: delegation.status,
                    signatureValid: capability ? Boolean(capability.signature_b64) && !capability.is_revoked : false,
                    capabilityPayload: capability
                      ? {
                          cap_id: capability.id,
                          task_id: capability.task_id,
                          allowed_actions: capability.allowed_actions,
                          allowed_resources: capability.allowed_resources,
                          max_uses: capability.max_uses,
                          nonce: capability.nonce,
                          expires_at: capability.expires_at,
                          signature_b64: capability.signature_b64,
                        }
                      : null,
                    raw: { delegation, capability },
                  })
                }
                className="cursor-pointer hover:bg-slateElevated/70 transition-colors"
              >
                <td className="px-4 py-3">
                  <StatusBadge label={delegation.status} />
                </td>
                <td className="px-4 py-3 font-mono text-steelPlatinum">
                  {agents[delegation.parent_agent_id] || delegation.parent_agent_id.slice(0, 8)} →{" "}
                  {agents[delegation.child_agent_id] || delegation.child_agent_id.slice(0, 8)}
                </td>
                <td className="px-4 py-3 font-mono text-amberGold">
                  {capability ? capability.allowed_actions.join(", ") : delegation.rejection_reason || "—"}
                </td>
                <td className="px-4 py-3 font-mono text-steelMuted">
                  {capability ? capability.allowed_resources.join(", ") : "—"}
                </td>
                <td className="px-4 py-3 font-mono text-[11px] text-steelMuted">
                  {capability ? `${capability.uses_count}/${capability.max_uses} (${capability.nonce.slice(0, 10)}...)` : "N/A"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <ProofInspectorDrawer proof={selectedProof} onClose={() => setSelectedProof(null)} />
    </div>
  );
}

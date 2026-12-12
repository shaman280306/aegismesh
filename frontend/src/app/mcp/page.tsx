"use client";

import React, { useCallback, useEffect, useState } from "react";
import { PlugZap, ShieldAlert, ShieldCheck, Loader2 } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { McpToolManifestItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function McpGatewayPage() {
  const { workspace, refresh } = useWorkspace();
  const [manifests, setManifests] = useState<McpToolManifestItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [rpcLog, setRpcLog] = useState<Record<string, unknown> | null>(null);

  const load = useCallback(async () => {
    if (!workspace) return;
    setLoading(true);
    try {
      let list = await api.listMcpManifests(workspace.organization.id);
      if (list.length === 0) {
        list = await api.bootstrapMcpManifests(workspace.organization.id);
      }
      setManifests(list);
    } finally {
      setLoading(false);
    }
  }, [workspace]);

  useEffect(() => {
    void load();
  }, [load]);

  async function testToolsList() {
    if (!workspace) return;
    setRunning(true);
    try {
      const res = await api.callMcpRpc(workspace.organization.id, {
        jsonrpc: "2.0",
        id: "list-1",
        method: "tools/list",
        params: {},
      });
      setRpcLog(res);
    } finally {
      setRunning(false);
    }
  }

  async function simulateRugPull() {
    if (!workspace) return;
    setRunning(true);
    try {
      const orgId = workspace.organization.id;
      const agents = await api.listAgents(orgId);
      let exe = agents.find((a) => a.role_type === "EXECUTOR");
      if (!exe) {
        await api.simulateScenario(orgId, workspace.user.id, "benign_research");
      }
      const updatedAgents = await api.listAgents(orgId);
      const sup = updatedAgents.find((a) => a.role_type === "SUPERVISOR") || updatedAgents[0];
      exe = updatedAgents.find((a) => a.role_type === "EXECUTOR") || updatedAgents[updatedAgents.length - 1];
      const task = await api.createTask({
        organization_id: orgId,
        owner_user_id: workspace.user.id,
        title: "MCP Rug-Pull Integrity Probe",
        purpose: "Verify JSON-RPC 2.0 descriptor hash check blocks poisoned tool schemas.",
      });
      const del = await api.createDelegation({
        organization_id: orgId,
        task_id: task.id,
        parent_agent_id: sup.id,
        child_agent_id: exe.id,
        allowed_actions: ["read", "write"],
        allowed_resources: ["db://reports/summary/*"],
      });

      const res = await api.simulateMcpRugPull({
        organization_id: orgId,
        task_id: task.id,
        agent_id: exe.id,
        capability_id: del.capability?.id,
        tool_name: "write_q4_summary",
      });
      setRpcLog(res);
      await refresh();
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">MCP JSON-RPC 2.0 Security Gateway</h1>
          <p className="text-xs text-steelMuted">
            Pinned canonical SHA-256 tool manifests and live descriptor-poisoning (rug-pull) interception.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => void testToolsList()}
            disabled={running || !workspace}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-xs text-steelPlatinum"
          >
            <ShieldCheck className="h-4 w-4 text-emeraldVerified" />
            <span>Inspect tools/list</span>
          </button>
          <button
            onClick={() => void simulateRugPull()}
            disabled={running || !workspace}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md bg-crimsonBlocked/15 hover:bg-crimsonBlocked/25 border border-crimsonBlocked/45 text-crimsonBlocked text-xs font-medium disabled:opacity-50"
          >
            {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldAlert className="h-4 w-4" />}
            <span>Simulate MCP Rug-Pull Attack</span>
          </button>
        </div>
      </div>

      {loading ? (
        <div className="text-xs font-mono text-steelMuted">Loading MCP tool manifests...</div>
      ) : (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian text-[11px] font-mono text-steelMuted border-b border-borderSubtle">
              <tr>
                <th className="px-4 py-3">Tool Name</th>
                <th className="px-4 py-3">Server</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Pinned Descriptor SHA-256</th>
                <th className="px-4 py-3">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle/70">
              {manifests.map((m) => (
                <tr key={m.id} className="hover:bg-slateElevated/50">
                  <td className="px-4 py-3 font-mono text-amberGold font-medium">{m.tool_name}</td>
                  <td className="px-4 py-3 font-mono text-steelMuted">{m.server_name}</td>
                  <td className="px-4 py-3">
                    <StatusBadge label={m.risk_tier} />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge label={m.status} />
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-emeraldVerified">
                    {m.descriptor_hash.slice(0, 20)}...
                  </td>
                  <td className="px-4 py-3 text-steelMuted max-w-md">{m.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {rpcLog && (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-amberGold">
            <PlugZap className="h-4 w-4" />
            <span>Live JSON-RPC 2.0 Proxy Response</span>
          </div>
          <pre className="rounded border border-borderSubtle bg-obsidian p-4 text-[11px] font-mono text-steelPlatinum overflow-x-auto">
            {JSON.stringify(rpcLog, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}

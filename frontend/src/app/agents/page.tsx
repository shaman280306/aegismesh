"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Plus, ShieldAlert, ShieldCheck, ShieldOff } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AgentItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function AgentsPage() {
  const { workspace } = useWorkspace();
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [showForm, setShowForm] = useState(false);
  const [name, setName] = useState("");
  const [roleType, setRoleType] = useState("RESEARCHER");
  const [identityUri, setIdentityUri] = useState("");
  const [err, setErr] = useState<string | null>(null);

  const loadAgents = useCallback(async () => {
    if (!workspace) return;
    setLoading(true);
    try {
      setAgents(await api.listAgents(workspace.organization.id));
    } finally {
      setLoading(false);
    }
  }, [workspace]);

  useEffect(() => {
    void loadAgents();
  }, [loadAgents]);

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    if (!workspace) return;
    setErr(null);
    try {
      await api.registerAgent({
        organization_id: workspace.organization.id,
        name,
        role_type: roleType,
        identity_uri: identityUri,
      });
      setName("");
      setIdentityUri("");
      setShowForm(false);
      await loadAgents();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Registration failed");
    }
  }

  async function handleRevoke(agentId: string) {
    if (!workspace) return;
    await api.revokeAgent(agentId, workspace.organization.id, "Operator initiated containment revocation");
    await loadAgents();
  }

  async function handleQuarantine(agentId: string) {
    if (!workspace) return;
    await api.quarantineAgent(agentId, workspace.organization.id, "Operator initiated quarantine");
    await loadAgents();
  }

  async function handleRestore(agentId: string) {
    if (!workspace) return;
    await api.restoreAgent(agentId, workspace.organization.id);
    await loadAgents();
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Agent Identity Inventory</h1>
          <p className="text-xs text-slate-400">Ed25519 principal identities and real-time containment revocation.</p>
        </div>
        <button
          onClick={() => setShowForm((v) => !v)}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-cyanAccent/15 hover:bg-cyanAccent/25 border border-cyanAccent/40 text-cyanAccent text-xs font-medium"
        >
          <Plus className="h-4 w-4" />
          <span>Register Agent</span>
        </button>
      </div>

      {showForm && (
        <form onSubmit={(e) => void handleRegister(e)} className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              required
              placeholder="Agent Name (e.g. analyst-02)"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-3 py-2 text-xs text-slate-200"
            />
            <select
              value={roleType}
              onChange={(e) => setRoleType(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-3 py-2 text-xs text-slate-200"
            >
              <option value="SUPERVISOR">SUPERVISOR</option>
              <option value="RESEARCHER">RESEARCHER</option>
              <option value="VALIDATOR">VALIDATOR</option>
              <option value="EXECUTOR">EXECUTOR</option>
              <option value="CUSTOM">CUSTOM</option>
            </select>
            <input
              required
              placeholder="agent://aegismesh/analyst-02"
              value={identityUri}
              onChange={(e) => setIdentityUri(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-3 py-2 text-xs font-mono text-slate-200"
            />
          </div>
          {err && <div className="text-xs text-crimsonBlocked font-mono">{err}</div>}
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="px-3 py-1.5 rounded border border-borderSubtle text-xs text-slate-400"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-1.5 rounded bg-cyanAccent/20 border border-cyanAccent/40 text-cyanAccent text-xs font-medium"
            >
              Generate Ed25519 Key & Register
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <div className="text-xs font-mono text-slate-400">Loading agents...</div>
      ) : agents.length === 0 ? (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-8 text-center text-xs text-slate-400">
          No agents registered yet. Click <span className="text-cyanAccent">Register Agent</span> or run a simulation in
          the Attack Lab.
        </div>
      ) : (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-hidden">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian text-[11px] font-mono text-slate-400 border-b border-borderSubtle">
              <tr>
                <th className="px-4 py-3">Name</th>
                <th className="px-4 py-3">Role</th>
                <th className="px-4 py-3">Identity URI</th>
                <th className="px-4 py-3">Algorithm</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle/60">
              {agents.map((a) => (
                <tr key={a.id} className="hover:bg-slateElevated/50">
                  <td className="px-4 py-3 font-medium text-slate-100">
                    <Link href={`/agents/${a.id}`} className="text-cyanAccent hover:underline">
                      {a.name}
                    </Link>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{a.role_type}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{a.identity_uri}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{a.key_algorithm}</td>
                  <td className="px-4 py-3">
                    <StatusBadge label={a.status} />
                  </td>
                  <td className="px-4 py-3 text-right space-x-2">
                    {a.status === "ACTIVE" && (
                      <>
                        <button
                          onClick={() => void handleQuarantine(a.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-amberGold/40 bg-amberGold/10 text-amberGold text-[11px] hover:bg-amberGold/20"
                        >
                          <ShieldAlert className="h-3 w-3" />
                          <span>Quarantine</span>
                        </button>
                        <button
                          onClick={() => void handleRevoke(a.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-crimsonBlocked/40 bg-crimsonBlocked/10 text-crimsonBlocked text-[11px] hover:bg-crimsonBlocked/20"
                        >
                          <ShieldOff className="h-3 w-3" />
                          <span>Revoke</span>
                        </button>
                      </>
                    )}
                    {a.status === "QUARANTINED" && (
                      <button
                        onClick={() => void handleRestore(a.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-emeraldVerified/40 bg-emeraldVerified/10 text-emeraldVerified text-[11px] hover:bg-emeraldVerified/20"
                      >
                        <ShieldCheck className="h-3 w-3" />
                        <span>Restore</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

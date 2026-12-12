"use client";

import React, { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AgentItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function AgentDetailPage() {
  const params = useParams<{ id: string }>();
  const { workspace } = useWorkspace();
  const [agent, setAgent] = useState<AgentItem | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!workspace || !params.id) return;
    api
      .getAgent(workspace.organization.id, params.id)
      .then(setAgent)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load agent"));
  }, [workspace, params.id]);

  if (error) return <div className="text-xs font-mono text-crimsonBlocked">{error}</div>;
  if (!agent) return <div className="text-xs font-mono text-slate-400">Loading agent details...</div>;

  return (
    <div className="space-y-6">
      <Link href="/agents" className="inline-flex items-center gap-1.5 text-xs text-cyanAccent hover:underline">
        <ArrowLeft className="h-3.5 w-3.5" />
        <span>Back to Inventory</span>
      </Link>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold text-slate-100">{agent.name}</h1>
            <div className="text-xs font-mono text-slate-400">{agent.identity_uri}</div>
          </div>
          <div className="flex items-center gap-2">
            <StatusBadge label={agent.role_type} />
            <StatusBadge label={agent.status} />
          </div>
        </div>

        <div>
          <div className="text-[11px] font-mono text-slate-400 mb-1.5">Ed25519 PUBLIC KEY (PEM)</div>
          <pre className="rounded border border-borderSubtle bg-obsidian p-3 text-[11px] font-mono text-emeraldVerified overflow-x-auto">
            {agent.public_key_pem}
          </pre>
        </div>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5">
        <h2 className="text-sm font-semibold text-slate-100 mb-3">Attenuated Capabilities</h2>
        {!agent.capabilities || agent.capabilities.length === 0 ? (
          <div className="text-xs text-slate-500">No capabilities issued to this agent yet.</div>
        ) : (
          <div className="space-y-2.5">
            {agent.capabilities.map((cap) => (
              <div key={cap.id} className="rounded border border-borderSubtle bg-obsidian p-3 text-xs space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-slate-300">Cap ID: {cap.id}</span>
                  <StatusBadge label={cap.is_revoked ? "REVOKED" : "ACTIVE"} />
                </div>
                <div className="font-mono text-[11px] text-cyanAccent">
                  Actions: {cap.allowed_actions.join(", ")}
                </div>
                <div className="font-mono text-[11px] text-slate-400">
                  Resources: {cap.allowed_resources.join(", ")}
                </div>
                <div className="font-mono text-[11px] text-slate-500">
                  Uses: {cap.uses_count}/{cap.max_uses} | Expires: {cap.expires_at}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

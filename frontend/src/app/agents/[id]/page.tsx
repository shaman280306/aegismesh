"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { ArrowLeft, KeyRound, RefreshCw, ShieldOff } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AgentItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function AgentDetailPage() {
  const params = useParams<{ id: string }>();
  const { workspace } = useWorkspace();
  const [agent, setAgent] = useState<AgentItem | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rotating, setRotating] = useState(false);

  const load = useCallback(async () => {
    if (!workspace || !params.id) return;
    try {
      setAgent(await api.getAgent(workspace.organization.id, params.id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load agent");
    }
  }, [workspace, params.id]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleRotateKey() {
    if (!workspace || !agent) return;
    setRotating(true);
    try {
      await api.rotateAgentKey(agent.id, workspace.organization.id, 24, false);
      await load();
    } finally {
      setRotating(false);
    }
  }

  async function handleRevokeVersion(version: number) {
    if (!workspace || !agent) return;
    await api.revokeKeyVersion(agent.id, workspace.organization.id, version);
    await load();
  }

  if (error) return <div className="text-xs font-mono text-crimsonBlocked">{error}</div>;
  if (!agent) return <div className="text-xs font-mono text-steelMuted">Loading agent details...</div>;

  return (
    <div className="space-y-6">
      <Link href="/agents" className="inline-flex items-center gap-1.5 text-xs text-amberGold hover:underline">
        <ArrowLeft className="h-3.5 w-3.5" />
        <span>Back to Inventory</span>
      </Link>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold text-steelPlatinum">{agent.name}</h1>
            <div className="text-xs font-mono text-steelMuted">{agent.identity_uri}</div>
          </div>
          <div className="flex items-center gap-2">
            <StatusBadge label={agent.role_type} />
            <StatusBadge label={agent.status} />
            {agent.status !== "REVOKED" && (
              <button
                onClick={() => void handleRotateKey()}
                disabled={rotating}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-amberGold/15 border border-amberGold/40 text-amberGold text-xs font-medium"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${rotating ? "animate-spin" : ""}`} />
                <span>Rotate Ed25519 Key (24h Grace)</span>
              </button>
            )}
          </div>
        </div>

        <div>
          <div className="text-[11px] font-mono text-steelMuted mb-1.5">ACTIVE Ed25519 PUBLIC KEY (PEM)</div>
          <pre className="rounded border border-borderSubtle bg-obsidian p-3 text-[11px] font-mono text-emeraldVerified overflow-x-auto">
            {agent.public_key_pem}
          </pre>
        </div>
      </div>

      {agent.key_versions && agent.key_versions.length > 0 && (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-amberGold">
            <KeyRound className="h-4 w-4" />
            <span>KMS Key Rotation Versions (AES-256-GCM Envelope Encrypted)</span>
          </div>
          <div className="space-y-2">
            {agent.key_versions.map((kv) => (
              <div key={kv.id} className="rounded border border-borderSubtle bg-obsidian p-3 flex items-center justify-between text-xs">
                <div className="font-mono space-x-3">
                  <span className="text-steelPlatinum font-semibold">v{kv.version}</span>
                  <StatusBadge label={kv.status} />
                  {kv.kms_encrypted && <span className="text-emeraldVerified text-[11px]">AES-256-GCM</span>}
                  {kv.expires_at && <span className="text-steelMuted text-[11px]">exp: {kv.expires_at}</span>}
                </div>
                {kv.status !== "REVOKED" && (
                  <button
                    onClick={() => void handleRevokeVersion(kv.version)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-crimsonBlocked/40 bg-crimsonBlocked/10 text-crimsonBlocked text-[11px]"
                  >
                    <ShieldOff className="h-3 w-3" />
                    <span>Revoke v{kv.version}</span>
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5">
        <h2 className="text-sm font-semibold text-steelPlatinum mb-3">Attenuated Capabilities</h2>
        {!agent.capabilities || agent.capabilities.length === 0 ? (
          <div className="text-xs text-steelMuted">No capabilities issued to this agent yet.</div>
        ) : (
          <div className="space-y-2.5">
            {agent.capabilities.map((cap) => (
              <div key={cap.id} className="rounded border border-borderSubtle bg-obsidian p-3 text-xs space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-steelPlatinum">Cap ID: {cap.id}</span>
                  <StatusBadge label={cap.is_revoked ? "REVOKED" : "ACTIVE"} />
                </div>
                <div className="font-mono text-[11px] text-amberGold">
                  Actions: {cap.allowed_actions.join(", ")}
                </div>
                <div className="font-mono text-[11px] text-steelMuted">
                  Resources: {cap.allowed_resources.join(", ")}
                </div>
                <div className="font-mono text-[11px] text-steelMuted">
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

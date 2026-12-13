"use client";

import React, { useCallback, useEffect, useState } from "react";
import { KeyRound, Plus, ShieldCheck, ShieldOff } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AuditIntegrityReport, ServiceApiKeyItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

const ALL_SCOPES = ["agents:write", "authorize:eval", "mcp:rpc", "rag:query", "experiments:run", "a2a:send", "memory:write"];

export default function SettingsPage() {
  const { workspace, health } = useWorkspace();
  const [integrity, setIntegrity] = useState<AuditIntegrityReport | null>(null);
  const [keys, setKeys] = useState<ServiceApiKeyItem[]>([]);
  const [keyName, setKeyName] = useState("");
  const [selectedScopes, setSelectedScopes] = useState<string[]>(["authorize:eval", "rag:query", "mcp:rpc"]);
  const [newRawKey, setNewRawKey] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const loadKeys = useCallback(async () => {
    if (!workspace) return;
    try {
      setKeys(await api.listApiKeys(workspace.organization.id));
    } catch {
      setKeys([]);
    }
  }, [workspace]);

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  async function checkIntegrity() {
    if (!workspace) return;
    setIntegrity(await api.verifyAuditIntegrity(workspace.organization.id));
  }

  function toggleScope(sc: string) {
    setSelectedScopes((prev) => (prev.includes(sc) ? prev.filter((x) => x !== sc) : [...prev, sc]));
  }

  async function handleCreateKey(e: React.FormEvent) {
    e.preventDefault();
    if (!workspace) return;
    setErr(null);
    setNewRawKey(null);
    try {
      const created = await api.createApiKey({
        organization_id: workspace.organization.id,
        name: keyName,
        scopes: selectedScopes,
        ttl_days: 90,
      });
      setNewRawKey(created.raw_key || null);
      setKeyName("");
      await loadKeys();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Failed to create API key");
    }
  }

  async function handleRevokeKey(keyId: string) {
    if (!workspace) return;
    await api.revokeApiKey(keyId, workspace.organization.id);
    await loadKeys();
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h1 className="text-lg font-semibold text-steelPlatinum">Tenant Isolation, Service API Key Vault & Audit Integrity</h1>
        <p className="text-xs text-steelMuted">
          Manage SHA-256 hashed `am_live_` SDK keys, inspect organization isolation, and verify ledger hash chains.
        </p>
      </div>

      {workspace && (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="font-mono text-steelMuted">
            ORGANIZATION ID: <span className="text-steelPlatinum">{workspace.organization.id}</span>
          </div>
          <div className="font-mono text-steelMuted">
            ORGANIZATION SLUG: <span className="text-steelPlatinum">{workspace.organization.slug}</span>
          </div>
          <div className="font-mono text-steelMuted">
            PRINCIPAL USER: <span className="text-steelPlatinum">{workspace.user.email} ({workspace.user.role})</span>
          </div>
          <div className="font-mono text-steelMuted">
            ACTIVE POLICY: <span className="text-amberGold">{workspace.active_policy.name} v{workspace.active_policy.version}</span>
          </div>
          {health && (
            <div className="font-mono text-steelMuted">
              DATABASE: <span className="text-emeraldVerified">{health.database}</span>
            </div>
          )}
        </div>
      )}

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-amberGold">
          <KeyRound className="h-4 w-4" />
          <span>Service API Key Vault (`X-Aegis-API-Key`)</span>
        </div>

        <form onSubmit={(e) => void handleCreateKey(e)} className="space-y-3 text-xs">
          <div className="flex flex-wrap gap-3">
            <input
              required
              placeholder="Key Name (e.g. langgraph-prod-runner)"
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              className="flex-1 min-w-[220px] rounded border border-borderSubtle bg-obsidian px-3 py-2 text-steelPlatinum"
            />
            <button
              type="submit"
              disabled={!workspace}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-amberGold/15 border border-amberGold/40 text-amberGold font-medium"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Mint Scoped Key</span>
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            {ALL_SCOPES.map((sc) => (
              <label key={sc} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-borderSubtle bg-obsidian font-mono text-[11px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedScopes.includes(sc)}
                  onChange={() => toggleScope(sc)}
                  className="accent-amber-500"
                />
                <span>{sc}</span>
              </label>
            ))}
          </div>
          {err && <div className="text-xs font-mono text-crimsonBlocked">{err}</div>}
        </form>

        {newRawKey && (
          <div className="rounded border border-emeraldVerified/50 bg-emeraldVerified/10 p-3 text-xs space-y-1">
            <div className="font-semibold text-emeraldVerified">New Service API Key Created (shown once):</div>
            <div className="font-mono text-steelPlatinum break-all select-all">{newRawKey}</div>
          </div>
        )}

        <div className="rounded border border-borderSubtle bg-obsidian overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] font-mono text-steelMuted border-b border-borderSubtle">
              <tr>
                <th className="px-3 py-2.5">Name</th>
                <th className="px-3 py-2.5">Prefix</th>
                <th className="px-3 py-2.5">Scopes</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle/60">
              {keys.map((k) => (
                <tr key={k.id}>
                  <td className="px-3 py-2.5 font-medium text-steelPlatinum">{k.name}</td>
                  <td className="px-3 py-2.5 font-mono text-amberGold">{k.key_prefix}...</td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-steelMuted">{k.scopes.join(", ")}</td>
                  <td className="px-3 py-2.5">
                    <StatusBadge label={k.is_active ? "ACTIVE" : "REVOKED"} />
                  </td>
                  <td className="px-3 py-2.5 text-right">
                    {k.is_active && (
                      <button
                        onClick={() => void handleRevokeKey(k.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-crimsonBlocked/40 bg-crimsonBlocked/10 text-crimsonBlocked text-[11px]"
                      >
                        <ShieldOff className="h-3 w-3" />
                        <span>Revoke</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {keys.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-3 py-4 text-center text-steelMuted">
                    No service API keys minted yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-steelPlatinum">Cryptographic Audit Ledger Check</h2>
            <p className="text-xs text-steelMuted">Recomputes SHA-256 hash chains across all 4 append-only tables.</p>
          </div>
          <button
            onClick={() => void checkIntegrity()}
            disabled={!workspace}
            className="inline-flex items-center gap-2 px-4 py-2 rounded bg-emeraldVerified/15 border border-emeraldVerified/40 text-emeraldVerified text-xs font-medium hover:bg-emeraldVerified/25"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>Run Full Integrity Audit</span>
          </button>
        </div>

        {integrity && (
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-xs">
              <StatusBadge label={integrity.valid ? "VALID" : "TAMPERED"} />
              <span className="font-mono text-steelPlatinum">Verified {integrity.total_records} records</span>
            </div>
            <pre className="rounded border border-borderSubtle bg-obsidian p-3 text-[11px] font-mono text-steelPlatinum overflow-x-auto">
              {JSON.stringify(integrity, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}

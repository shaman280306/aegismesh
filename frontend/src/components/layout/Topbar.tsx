"use client";

import React from "react";
import { RefreshCw, ShieldCheck, ShieldOff } from "lucide-react";
import { useWorkspace } from "./WorkspaceContext";
import { StatusBadge } from "./StatusBadge";

export function Topbar() {
  const { workspace, health, loading, error, refresh } = useWorkspace();

  return (
    <header className="h-14 border-b border-borderSubtle bg-slatePanel/80 backdrop-blur px-6 flex items-center justify-between">
      <div className="flex items-center gap-3 text-xs">
        <span className="text-slate-400 font-mono">TENANT:</span>
        <span className="font-medium text-slate-200">
          {workspace ? workspace.organization.name : loading ? "Bootstrapping..." : "Disconnected"}
        </span>
        {health?.active_policy_version && (
          <span className="hidden md:inline-flex items-center px-2 py-0.5 rounded bg-slateElevated border border-borderSubtle font-mono text-[11px] text-slate-300">
            Policy: {health.active_policy_version}
          </span>
        )}
      </div>

      <div className="flex items-center gap-3">
        {health ? (
          <div className="flex items-center gap-2 text-xs">
            <ShieldCheck className="h-4 w-4 text-emeraldVerified" />
            <span className="text-slate-400 hidden sm:inline">Audit Chain:</span>
            <StatusBadge label={health.audit_chain_integrity} />
          </div>
        ) : (
          <div className="flex items-center gap-1.5 text-xs text-crimsonBlocked">
            <ShieldOff className="h-4 w-4" />
            <span>{error ? "Backend Offline" : "Connecting..."}</span>
          </div>
        )}
        <button
          onClick={() => void refresh()}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-borderSubtle bg-slateElevated hover:border-cyanAccent/40 text-xs text-slate-300 transition-colors"
          title="Refresh control plane state"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          <span className="hidden sm:inline">Sync</span>
        </button>
      </div>
    </header>
  );
}

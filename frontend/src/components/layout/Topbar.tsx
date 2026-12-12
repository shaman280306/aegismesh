"use client";

import React from "react";
import Link from "next/link";
import { Bell, Command, RefreshCw, ShieldCheck, ShieldOff } from "lucide-react";
import { useWorkspace } from "./WorkspaceContext";
import { StatusBadge } from "./StatusBadge";

export function Topbar({ onOpenPalette }: { onOpenPalette?: () => void }) {
  const { workspace, health, pendingApprovalsCount, loading, error, refresh } = useWorkspace();

  return (
    <header className="h-14 border-b border-borderSubtle bg-slatePanel/90 backdrop-blur px-6 flex items-center justify-between gap-4">
      <div className="flex items-center gap-3 text-xs">
        <span className="text-steelMuted font-mono">TENANT:</span>
        <span className="font-medium text-steelPlatinum">
          {workspace ? workspace.organization.name : loading ? "Bootstrapping..." : "Disconnected"}
        </span>
        {workspace?.user?.role && (
          <span className="hidden lg:inline-flex items-center px-2 py-0.5 rounded bg-amberGold/10 border border-amberGold/30 font-mono text-[10px] text-amberGold">
            {workspace.user.role}
          </span>
        )}
        {health?.active_policy_version && (
          <span className="hidden xl:inline-flex items-center px-2 py-0.5 rounded bg-slateElevated border border-borderSubtle font-mono text-[11px] text-steelMuted">
            Policy: {health.active_policy_version}
          </span>
        )}
      </div>

      <div className="flex items-center gap-3">
        {onOpenPalette && (
          <button
            onClick={onOpenPalette}
            className="hidden sm:inline-flex items-center gap-2 px-2.5 py-1.5 rounded border border-borderSubtle bg-obsidian hover:border-amberGold/40 text-xs text-steelMuted hover:text-steelPlatinum transition-colors"
            title="Open Command Palette (Ctrl+K)"
          >
            <Command className="h-3.5 w-3.5 text-amberGold" />
            <span>Search</span>
            <kbd className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-slateElevated border border-borderSubtle">
              Ctrl+K
            </kbd>
          </button>
        )}

        <Link
          href="/approvals"
          className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border text-xs font-mono transition-colors ${
            pendingApprovalsCount > 0
              ? "border-amberGold/50 bg-amberGold/10 text-amberGold"
              : "border-borderSubtle bg-slateElevated text-steelMuted hover:text-steelPlatinum"
          }`}
          title="Human-in-the-Loop Approval Queue"
        >
          <Bell className="h-3.5 w-3.5" />
          <span>Approvals: {pendingApprovalsCount}</span>
        </Link>

        {health ? (
          <div className="flex items-center gap-2 text-xs">
            <ShieldCheck className="h-4 w-4 text-emeraldVerified" />
            <span className="text-steelMuted hidden md:inline">Ledger:</span>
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
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-borderSubtle bg-slateElevated hover:border-amberGold/40 text-xs text-steelPlatinum transition-colors"
          title="Refresh control plane state"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin text-amberGold" : ""}`} />
          <span className="hidden sm:inline">Sync</span>
        </button>
      </div>
    </header>
  );
}

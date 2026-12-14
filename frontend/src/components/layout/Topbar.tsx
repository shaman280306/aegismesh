"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Bell, Command, LogIn, Menu, Moon, RefreshCw, ShieldCheck, ShieldOff, Sun, UserCheck } from "lucide-react";
import { useWorkspace } from "./WorkspaceContext";
import { StatusBadge } from "./StatusBadge";

export function Topbar({
  onOpenPalette,
  onOpenMobileNav,
  mobileNavOpen = false,
}: {
  onOpenPalette?: () => void;
  onOpenMobileNav?: () => void;
  mobileNavOpen?: boolean;
}) {
  const { workspace, health, pendingApprovalsCount, loading, error, refresh } = useWorkspace();
  const [darkMode, setDarkMode] = useState(false);

  useEffect(() => {
    const saved = typeof window !== "undefined" ? window.localStorage.getItem("aegismesh_theme") : null;
    const isDark = saved === "dark";
    setDarkMode(isDark);
    document.documentElement.classList.toggle("dark", isDark);
  }, []);

  const toggleTheme = () => {
    const next = !darkMode;
    setDarkMode(next);
    document.documentElement.classList.toggle("dark", next);
    window.localStorage.setItem("aegismesh_theme", next ? "dark" : "light");
  };

  return (
    <header className="h-14 border-b border-borderSubtle bg-slatePanel/90 backdrop-blur px-3 sm:px-6 flex items-center justify-between gap-2 sm:gap-4">
      <div className="flex items-center gap-2 sm:gap-3 text-xs min-w-0">
        {onOpenMobileNav && (
          <button
            type="button"
            onClick={onOpenMobileNav}
            className="md:hidden inline-flex items-center justify-center p-1.5 rounded border border-borderSubtle bg-slateElevated text-steelPlatinum shrink-0"
            aria-label="Open navigation menu"
            aria-expanded={mobileNavOpen}
          >
            <Menu className="h-4 w-4" />
          </button>
        )}
        <span className="hidden sm:inline text-steelMuted font-mono shrink-0">TENANT:</span>
        <span className="font-medium text-steelPlatinum truncate max-w-[130px] sm:max-w-none">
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

      <div className="flex items-center gap-2.5">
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
          className={`inline-flex items-center gap-1.5 px-2 sm:px-2.5 py-1.5 rounded border text-xs font-mono transition-colors shrink-0 ${
            pendingApprovalsCount > 0
              ? "border-amberGold/50 bg-amberGold/10 text-amberGold"
              : "border-borderSubtle bg-slateElevated text-steelMuted hover:text-steelPlatinum"
          }`}
          title="Human-in-the-Loop Approval Queue"
        >
          <Bell className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Approvals:</span>
          <span>{pendingApprovalsCount}</span>
        </Link>

        {health ? (
          <div className="hidden md:flex items-center gap-2 text-xs">
            <ShieldCheck className="h-4 w-4 text-emeraldVerified" />
            <StatusBadge label={health.audit_chain_integrity} />
          </div>
        ) : (
          <div className="flex items-center gap-1.5 text-xs text-crimsonBlocked">
            <ShieldOff className="h-4 w-4" />
            <span>{error ? "Offline" : "Connecting..."}</span>
          </div>
        )}

        <Link
          href="/login"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-borderSubtle bg-slateElevated hover:border-amberGold/40 text-xs text-steelPlatinum transition-colors"
          title="Switch User / Role / Auth Portal"
        >
          {workspace ? (
            <>
              <UserCheck className="h-3.5 w-3.5 text-emeraldVerified" />
              <span className="hidden lg:inline font-mono text-[11px]">{workspace.user.email.split("@")[0]}</span>
            </>
          ) : (
            <>
              <LogIn className="h-3.5 w-3.5 text-amberGold" />
              <span>Sign In</span>
            </>
          )}
        </Link>

        <button
          onClick={toggleTheme}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-borderSubtle bg-slateElevated hover:border-amberGold/40 text-xs text-steelPlatinum transition-colors"
          title={darkMode ? "Switch to V7 Bright Pearl-White Spatial Theme" : "Switch to Secondary Dark Theme"}
          aria-label="Toggle color theme"
        >
          {darkMode ? <Sun className="h-3.5 w-3.5 text-amberGold" /> : <Moon className="h-3.5 w-3.5 text-amberGold" />}
        </button>

        <button
          onClick={() => void refresh()}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-borderSubtle bg-slateElevated hover:border-amberGold/40 text-xs text-steelPlatinum transition-colors"
          title="Refresh control plane state"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin text-amberGold" : ""}`} />
        </button>
      </div>
    </header>
  );
}

"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bot,
  CheckSquare,
  FileBarChart,
  FlaskConical,
  GitBranch,
  KeyRound,
  LayoutDashboard,
  Network,
  PlugZap,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

const NAV_GROUPS = [
  {
    title: "Control Plane",
    items: [
      { href: "/", label: "Mission Overview", icon: Shield },
      { href: "/dashboard", label: "Security Command", icon: LayoutDashboard },
      { href: "/lab", label: "Attack Simulation Lab", icon: FlaskConical },
      { href: "/provenance", label: "DEAG Trust Graph", icon: Network },
      { href: "/mcp", label: "MCP Gateway", icon: PlugZap },
    ],
  },
  {
    title: "Identity & Policy",
    items: [
      { href: "/approvals", label: "Approval Queue", icon: CheckSquare },
      { href: "/agents", label: "Agent Inventory", icon: Bot },
      { href: "/delegations", label: "Delegation Chains", icon: GitBranch },
      { href: "/policies", label: "Policy Engine", icon: KeyRound },
      { href: "/decisions", label: "Decisions Explorer", icon: ShieldCheck },
      { href: "/events", label: "Audit & Effect Ledger", icon: ScrollText },
    ],
  },
  {
    title: "Research & Telemetry",
    items: [
      { href: "/experiments", label: "Benchmark Matrix", icon: Activity },
      { href: "/analytics", label: "ML Anomaly Detection", icon: Sparkles },
      { href: "/reports", label: "Research Reports", icon: FileBarChart },
      { href: "/settings", label: "Tenant & Integrity", icon: Settings },
    ],
  },
];

export function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="w-64 shrink-0 border-r border-borderSubtle bg-slatePanel flex flex-col min-h-screen">
      <div className="px-5 py-4 border-b border-borderSubtle flex items-center gap-3">
        <div className="h-9 w-9 rounded-lg bg-amberGold/10 border border-amberGold/35 flex items-center justify-center text-amberGold">
          <ShieldAlert className="h-5 w-5" />
        </div>
        <div>
          <div className="text-sm font-semibold tracking-tight text-steelPlatinum">AegisMesh</div>
          <div className="text-[11px] font-mono text-amberGold">V2 DEAG CONTROL PLANE</div>
        </div>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-6 overflow-y-auto">
        {NAV_GROUPS.map((group) => (
          <div key={group.title}>
            <div className="px-2.5 mb-2 text-[10px] font-mono font-semibold uppercase tracking-wider text-steelMuted">
              {group.title}
            </div>
            <div className="space-y-1">
              {group.items.map((item) => {
                const active =
                  item.href === "/" ? pathname === "/" : pathname === item.href || pathname.startsWith(`${item.href}/`);
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center gap-2.5 px-2.5 py-2 rounded-md text-xs font-medium transition-colors ${
                      active
                        ? "bg-amberGold/10 text-amberGold border border-amberGold/30"
                        : "text-steelMuted hover:text-steelPlatinum hover:bg-slateElevated border border-transparent"
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-4 border-t border-borderSubtle text-[11px] text-steelMuted font-mono">
        <div>Every Agent. Every Delegation.</div>
        <div className="text-amberGold/90">Every Action. Verified.</div>
      </div>
    </aside>
  );
}

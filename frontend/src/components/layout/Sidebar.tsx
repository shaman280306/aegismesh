"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bot,
  CheckSquare,
  DatabaseZap,
  FileBarChart,
  FileCheck2,
  FlaskConical,
  GitBranch,
  History,
  KeyRound,
  LayoutDashboard,
  Lock,
  Network,
  PlugZap,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Swords,
  TreePine,
  Verified,
  Wand2,
  Waypoints,
  X,
} from "lucide-react";

const NAV_GROUPS = [
  {
    title: "Control Plane",
    items: [
      { href: "/", label: "Mission Overview", icon: Shield },
      { href: "/dashboard", label: "SOC Command", icon: LayoutDashboard },
      { href: "/lab", label: "Attack Simulation Lab", icon: FlaskConical },
      { href: "/provenance", label: "DEAG Trust Graph", icon: Network },
    ],
  },
  {
    title: "Zero-Trust Gateways",
    items: [
      { href: "/mcp", label: "MCP Gateway", icon: PlugZap },
      { href: "/knowledge", label: "Secure RAG Firewall", icon: DatabaseZap },
      { href: "/mesh", label: "A2A & Memory Mesh", icon: Waypoints },
      { href: "/approvals", label: "Approval Queue", icon: CheckSquare },
    ],
  },
  {
    title: "Identity & Policy",
    items: [
      { href: "/agents", label: "Agent Inventory", icon: Bot },
      { href: "/delegations", label: "Delegation Chains", icon: GitBranch },
      { href: "/policies", label: "Policy Engine", icon: KeyRound },
      { href: "/decisions", label: "Decisions Explorer", icon: ShieldCheck },
      { href: "/forensics", label: "Forensic Replay", icon: History },
      { href: "/events", label: "Audit & Effect Ledger", icon: ScrollText },
    ],
  },
  {
    title: "Research & Admin",
    items: [
      { href: "/experiments", label: "Benchmark & Fuzz Lab", icon: Activity },
      { href: "/analytics", label: "ML Anomaly Detection", icon: Sparkles },
      { href: "/reports", label: "Research Reports", icon: FileBarChart },
      { href: "/compliance", label: "Compliance Evidence", icon: FileCheck2 },
      { href: "/settings", label: "API Keys & Integrity", icon: Settings },
      { href: "/login", label: "Auth Portal", icon: Lock },
    ],
  },
  {
    title: "V7 Compositional & Spatial",
    items: [
      { href: "/compositional", label: "Compositional Monitor", icon: Network },
      { href: "/transparency", label: "Merkle & Witnesses", icon: TreePine },
      { href: "/policy-synthesis", label: "Policy Synthesis", icon: Wand2 },
      { href: "/arena", label: "Red/Blue Arena", icon: Swords },
    ],
  },
  {
    title: "V6 Assurance Workbench",
    items: [
      { href: "/assurance", label: "Assurance Overview", icon: Verified },
      { href: "/formal", label: "Formal Models (TLA+)", icon: FileBarChart },
      { href: "/conformance", label: "AISVS Conformance", icon: ShieldCheck },
      { href: "/regressions", label: "Regression Gates", icon: History },
      { href: "/research", label: "Research Evaluation", icon: FlaskConical },
    ],
  },
];

export function Sidebar({
  mobileOpen = false,
  onClose,
}: {
  mobileOpen?: boolean;
  onClose?: () => void;
}) {
  const pathname = usePathname();

  return (
    <aside
      aria-label="Primary Navigation"
      className={`w-64 shrink-0 border-r border-borderSubtle bg-slatePanel flex-col min-h-screen ${
        mobileOpen
          ? "fixed inset-y-0 left-0 z-50 flex shadow-xl md:static md:shadow-none"
          : "hidden md:flex"
      }`}
    >
      <div className="px-5 py-4 border-b border-borderSubtle flex items-center gap-3">
        <div className="h-9 w-9 rounded-lg bg-amberGold/10 border border-amberGold/35 flex items-center justify-center text-amberGold shrink-0">
          <ShieldAlert className="h-5 w-5" />
        </div>
        <div className="min-w-0">
          <div className="text-sm font-semibold tracking-tight text-steelPlatinum">AegisMesh</div>
          <div className="text-[11px] font-mono text-amberGold">V7 COMPOSITIONAL MESH</div>
        </div>
        {onClose && (
          <button
            type="button"
            onClick={onClose}
            className="md:hidden ml-auto p-1 rounded border border-borderSubtle bg-slateElevated text-steelMuted hover:text-steelPlatinum"
            aria-label="Close navigation menu"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>

      <nav className="flex-1 px-3 py-4 space-y-5 overflow-y-auto">
        {NAV_GROUPS.map((group) => (
          <div key={group.title}>
            <div className="px-2.5 mb-2 text-[10px] font-mono font-semibold uppercase tracking-wider text-steelMuted">
              {group.title}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const active =
                  item.href === "/" ? pathname === "/" : pathname === item.href || pathname.startsWith(`${item.href}/`);
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => onClose?.()}
                    className={`flex items-center gap-2.5 px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors ${
                      active
                        ? "bg-amberGold/10 text-amberGold border border-amberGold/30"
                        : "text-steelMuted hover:text-steelPlatinum hover:bg-slateElevated border border-transparent"
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0" />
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

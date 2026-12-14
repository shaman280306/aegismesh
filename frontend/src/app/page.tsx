"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import dynamic from "next/dynamic";
import {
  ArrowRight,
  FlaskConical,
  Network,
  ShieldCheck,
  Swords,
  TreePine,
  Wand2,
} from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/layout/StatusBadge";
import type { AgentItem, DecisionItem } from "@/lib/types";

const SpatialAgentNetwork3D = dynamic(
  () => import("@/components/spatial/SpatialAgentNetwork3D").then((m) => m.SpatialAgentNetwork3D),
  { ssr: false, loading: () => <div className="h-80 rounded-xl border border-borderSubtle bg-slatePanel animate-pulse" /> }
);

export default function HomePage() {
  const { workspace, health } = useWorkspace();
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [decisions, setDecisions] = useState<DecisionItem[]>([]);
  const [counts, setCounts] = useState<{
    agents: number;
    decisions: number;
    alerts: number;
    effects: number;
    violations: number;
    merkleLeaves: number;
  } | null>(null);

  useEffect(() => {
    if (!workspace) return;
    const orgId = workspace.organization.id;
    Promise.all([
      api.listAgents(orgId),
      api.listDecisions(orgId),
      api.listAlerts(orgId),
      api.listEffects(orgId),
      api.listCompositionalViolations(orgId).catch(() => []),
      api.listMerkleLeaves(orgId).catch(() => []),
    ])
      .then(([ag, dec, al, ef, viols, leaves]) => {
        setAgents(ag);
        setDecisions(dec);
        setCounts({
          agents: ag.length,
          decisions: dec.length,
          alerts: al.length,
          effects: ef.length,
          violations: viols.length,
          merkleLeaves: leaves.length,
        });
      })
      .catch(() => setCounts(null));
  }, [workspace]);

  const spatialNodes = useMemo(
    () =>
      agents.map((a) => ({
        id: a.id,
        label: a.name,
        role: a.role_type,
        status: a.status,
      })),
    [agents]
  );

  const spatialEdges = useMemo(() => {
    const out: Array<{ source: string; target: string; label: string; tainted?: boolean }> = [];
    for (let i = 0; i < agents.length - 1; i++) {
      const hasDeny = decisions.some((d) => d.principal_agent_id === agents[i + 1].id && d.decision === "DENY");
      out.push({
        source: agents[i].id,
        target: agents[i + 1].id,
        label: hasDeny ? "DENY_GUARDED" : "DELEGATION",
        tainted: hasDeny,
      });
    }
    return out;
  }, [agents, decisions]);

  return (
    <div className="max-w-7xl mx-auto space-y-6">
      <div className="rounded-xl border border-borderSubtle bg-slatePanel p-7 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-amberGold/10 border border-amberGold/30 text-amberGold text-[11px] font-mono mb-3">
              <span>AEGISMESH V7 • COMPOSITIONAL &amp; TRANSPARENT ASSURANCE</span>
            </div>
            <h1 className="text-2xl font-semibold text-steelPlatinum tracking-tight">
              Every Agent. Every Delegation. Every Action. Verified.
            </h1>
            <p className="text-sm text-steelMuted mt-2 max-w-3xl leading-relaxed">
              Open-source cybersecurity control plane and empirical research workbench for multi-agent AI:
              Ed25519 capability attenuation, finite-trace LTL compositional monitoring, cross-agent budgets,
              RFC 6962 Merkle transparency with external witnesses, counterexample-guided policy synthesis, and
              real MCP transport security.
            </p>
          </div>
          {health && <StatusBadge label={health.status === "ok" ? "CONTROL PLANE ONLINE" : "DEGRADED"} />}
        </div>

        <div className="flex flex-wrap gap-2.5 mt-6">
          <Link
            href="/compositional"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-amberGold text-white hover:bg-amberGoldHover text-xs font-medium transition-colors shadow-sm"
          >
            <Network className="h-4 w-4" />
            <span>Compositional Monitor &amp; Budgets</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
          <Link
            href="/transparency"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-slateElevated hover:border-amberGold/50 border border-borderSubtle text-steelPlatinum text-xs font-medium transition-colors"
          >
            <TreePine className="h-4 w-4 text-emeraldVerified" />
            <span>Merkle Transparency &amp; Witnesses</span>
          </Link>
          <Link
            href="/policy-synthesis"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-slateElevated hover:border-amberGold/50 border border-borderSubtle text-steelPlatinum text-xs font-medium transition-colors"
          >
            <Wand2 className="h-4 w-4 text-cobaltAccent" />
            <span>Policy Synthesis</span>
          </Link>
          <Link
            href="/arena"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-slateElevated hover:border-amberGold/50 border border-borderSubtle text-steelPlatinum text-xs font-medium transition-colors"
          >
            <Swords className="h-4 w-4 text-crimsonBlocked" />
            <span>Red/Blue Arena</span>
          </Link>
          <Link
            href="/lab"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-slateElevated hover:border-amberGold/50 border border-borderSubtle text-steelPlatinum text-xs font-medium transition-colors"
          >
            <FlaskConical className="h-4 w-4 text-cyanAccent" />
            <span>Attack Lab</span>
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-6 gap-3.5">
        {[
          { label: "AGENTS", value: counts?.agents ?? "—", sub: "Ed25519 keys" },
          { label: "DECISIONS", value: counts?.decisions ?? "—", sub: "Fail-closed authz" },
          { label: "EFFECT RECORDS", value: counts?.effects ?? "—", sub: "SHA-256 deltas" },
          { label: "ALERTS", value: counts?.alerts ?? "—", sub: "Security anomalies" },
          { label: "LTL VIOLATIONS", value: counts?.violations ?? "—", sub: "Compositional trace" },
          { label: "MERKLE LEAVES", value: counts?.merkleLeaves ?? "—", sub: "RFC 6962 log" },
        ].map((card) => (
          <div key={card.label} className="rounded-lg border border-borderSubtle bg-slatePanel p-4 shadow-sm">
            <div className="text-[10px] font-mono text-steelMuted uppercase">{card.label}</div>
            <div className="text-2xl font-semibold text-steelPlatinum mt-1">{card.value}</div>
            <div className="text-[11px] text-steelMuted mt-0.5">{card.sub}</div>
          </div>
        ))}
      </div>

      <SpatialAgentNetwork3D
        nodes={spatialNodes}
        edges={spatialEdges}
        title="Live Spatial Multi-Agent Delegation & Trust Graph (Three.js / 2D Fallback)"
        height={350}
      />

      <div className="rounded-xl border border-borderSubtle bg-slatePanel p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3 text-xs text-steelMuted">
          <ShieldCheck className="h-5 w-5 text-emeraldVerified shrink-0" />
          <span>
            Live control plane metrics sourced directly from local SQLite/PostgreSQL storage. Switch between Bright-First
            Spatial mode and Dark mode anytime from the top bar.
          </span>
        </div>
        <Link
          href="/formal"
          className="text-xs font-mono text-amberGold hover:underline inline-flex items-center gap-1"
        >
          <span>Inspect V6+V7 TLA+ Formal Models</span>
          <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      </div>
    </div>
  );
}

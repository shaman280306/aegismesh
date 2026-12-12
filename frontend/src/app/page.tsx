"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, FlaskConical, Network, ShieldCheck, Lock, FileCheck2 } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function HomePage() {
  const { workspace, health } = useWorkspace();
  const [counts, setCounts] = useState<{ agents: number; decisions: number; alerts: number; effects: number } | null>(
    null
  );

  useEffect(() => {
    if (!workspace) return;
    const orgId = workspace.organization.id;
    Promise.all([api.listAgents(orgId), api.listDecisions(orgId), api.listAlerts(orgId), api.listEffects(orgId)])
      .then(([agents, decisions, alerts, effects]) => {
        setCounts({
          agents: agents.length,
          decisions: decisions.length,
          alerts: alerts.length,
          effects: effects.length,
        });
      })
      .catch(() => setCounts(null));
  }, [workspace]);

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      <div className="rounded-xl border border-borderSubtle bg-slatePanel p-7">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-cyanAccent/10 border border-cyanAccent/30 text-cyanAccent text-[11px] font-mono mb-3">
              <span>EFFECT-CENTRIC DELEGATION ASSURANCE (DEAG)</span>
            </div>
            <h1 className="text-2xl font-semibold text-slate-100 tracking-tight">
              Every Agent. Every Delegation. Every Action. Verified.
            </h1>
            <p className="text-sm text-slate-400 mt-2 max-w-3xl leading-relaxed">
              AegisMesh is a deterministic security control plane and empirical research workbench for multi-agent AI
              workflows—combining Ed25519 capability attenuation, cross-agent provenance taint gates, and
              before/after SHA-256 state effect verification.
            </p>
          </div>
          {health && <StatusBadge label={health.status === "ok" ? "CONTROL PLANE ONLINE" : "DEGRADED"} />}
        </div>

        <div className="flex flex-wrap gap-3 mt-6">
          <Link
            href="/lab"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-cyanAccent/15 hover:bg-cyanAccent/25 border border-cyanAccent/40 text-cyanAccent text-xs font-medium transition-colors"
          >
            <FlaskConical className="h-4 w-4" />
            <span>Launch Attack Simulation Lab</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
          <Link
            href="/dashboard"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-slateElevated hover:border-slate-500 border border-borderSubtle text-slate-200 text-xs font-medium transition-colors"
          >
            <span>Open Security Command Dashboard</span>
          </Link>
          <Link
            href="/provenance"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-slateElevated hover:border-slate-500 border border-borderSubtle text-slate-200 text-xs font-medium transition-colors"
          >
            <Network className="h-4 w-4 text-cobaltAccent" />
            <span>Inspect DEAG Provenance Graph</span>
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">REGISTERED AGENTS</div>
          <div className="text-2xl font-semibold text-slate-100 mt-1">{counts ? counts.agents : "—"}</div>
          <div className="text-[11px] text-slate-500 mt-1">Ed25519 principal identities</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">POLICY EVALUATIONS</div>
          <div className="text-2xl font-semibold text-cyanAccent mt-1">{counts ? counts.decisions : "—"}</div>
          <div className="text-[11px] text-slate-500 mt-1">Fail-closed deterministic checks</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">EFFECT HASH RECORDS</div>
          <div className="text-2xl font-semibold text-emeraldVerified mt-1">{counts ? counts.effects : "—"}</div>
          <div className="text-[11px] text-slate-500 mt-1">SHA-256 before/after state proofs</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-slate-400">SECURITY ALERTS</div>
          <div className="text-2xl font-semibold text-amberTaint mt-1">{counts ? counts.alerts : "—"}</div>
          <div className="text-[11px] text-slate-500 mt-1">Deterministic + ML prioritized</div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-2">
          <Lock className="h-5 w-5 text-cyanAccent" />
          <h3 className="text-sm font-semibold text-slate-100">Cryptographic Capability Attenuation</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            Every delegation edge issues an Ed25519-signed capability enforcing strict action subset, resource sub-scope,
            task binding, expiry, and single-use nonce replay bounds.
          </p>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-2">
          <ShieldCheck className="h-5 w-5 text-amberTaint" />
          <h3 className="text-sm font-semibold text-slate-100">Provenance Taint Containment</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            Tracks UNTRUSTED_EXTERNAL and TAINTED_INJECTION labels across multi-agent hops, deterministically blocking
            downstream state mutations without human approval.
          </p>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-2">
          <FileCheck2 className="h-5 w-5 text-emeraldVerified" />
          <h3 className="text-sm font-semibold text-slate-100">Tamper-Evident Effect Ledger</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            Records canonical SHA-256 before/after resource hashes chained in an append-only ledger to prove whether
            protected state was mutated or kept intact.
          </p>
        </div>
      </div>
    </div>
  );
}

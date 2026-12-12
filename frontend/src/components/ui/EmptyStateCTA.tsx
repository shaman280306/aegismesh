"use client";

import React, { useState } from "react";
import { Play, Loader2, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { useWorkspace } from "@/components/layout/WorkspaceContext";

export function EmptyStateCTA({
  title,
  description,
  onCompleted,
}: {
  title: string;
  description: string;
  onCompleted?: () => void | Promise<void>;
}) {
  const { workspace, refresh } = useWorkspace();
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function runInitialSimulation() {
    if (!workspace) return;
    setRunning(true);
    setErr(null);
    try {
      await api.simulateScenario(workspace.organization.id, workspace.user.id, "benign_research");
      await api.simulateScenario(workspace.organization.id, workspace.user.id, "indirect_injection");
      await refresh();
      if (onCompleted) await onCompleted();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Simulation failed");
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="rounded-lg border border-borderSubtle bg-slatePanel p-8 text-center max-w-xl mx-auto my-8">
      <div className="h-11 w-11 rounded-full bg-cyanAccent/10 border border-cyanAccent/30 flex items-center justify-center text-cyanAccent mx-auto mb-4">
        <ShieldAlert className="h-5 w-5" />
      </div>
      <h3 className="text-base font-semibold text-slate-100">{title}</h3>
      <p className="text-xs text-slate-400 mt-2 leading-relaxed">{description}</p>
      {err && <p className="text-xs text-crimsonBlocked mt-3 font-mono">{err}</p>}
      <button
        onClick={() => void runInitialSimulation()}
        disabled={running || !workspace}
        className="mt-5 inline-flex items-center gap-2 px-4 py-2 rounded-md bg-cyanAccent/15 hover:bg-cyanAccent/25 border border-cyanAccent/40 text-cyanAccent text-xs font-medium transition-colors disabled:opacity-50"
      >
        {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
        <span>{running ? "Running 4-Agent Simulation..." : "Run Initial 4-Agent Simulation"}</span>
      </button>
    </div>
  );
}

"use client";

import React, { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { DeagGraphResponse, TaskItem } from "@/lib/types";
import { DeagFlowGraph } from "@/components/graph/DeagFlowGraph";
import { EmptyStateCTA } from "@/components/ui/EmptyStateCTA";
import { StatusBadge } from "@/components/layout/StatusBadge";

function ProvenanceInner() {
  const { workspace } = useWorkspace();
  const searchParams = useSearchParams();
  const urlTaskId = searchParams.get("taskId");

  const [tasks, setTasks] = useState<TaskItem[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string>("");
  const [graph, setGraph] = useState<DeagGraphResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const loadTasks = useCallback(async () => {
    if (!workspace) return;
    setLoading(true);
    try {
      const list = await api.listTasks(workspace.organization.id);
      setTasks(list);
      if (urlTaskId && list.some((t) => t.id === urlTaskId)) {
        setSelectedTaskId(urlTaskId);
      } else if (list.length > 0 && !selectedTaskId) {
        setSelectedTaskId(list[0].id);
      }
    } finally {
      setLoading(false);
    }
  }, [workspace, urlTaskId, selectedTaskId]);

  useEffect(() => {
    void loadTasks();
  }, [loadTasks]);

  useEffect(() => {
    if (!workspace || !selectedTaskId) return;
    api
      .getProvenanceGraph(workspace.organization.id, selectedTaskId)
      .then(setGraph)
      .catch(() => setGraph(null));
  }, [workspace, selectedTaskId]);

  if (loading) {
    return <div className="text-xs font-mono text-slate-400">Loading DEAG task graphs...</div>;
  }

  if (tasks.length === 0) {
    return (
      <EmptyStateCTA
        title="No DEAG Provenance Graphs Available"
        description="Run the initial 4-agent simulation to inspect interactive delegation chains, tainted data propagation, and resource effect nodes."
        onCompleted={loadTasks}
      />
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">DEAG Trust & Provenance Graph</h1>
          <p className="text-xs text-slate-400">
            Click any node or edge to inspect cryptographic scopes, taint labels, and SHA-256 state proofs.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-400 font-mono">TASK:</span>
          <select
            value={selectedTaskId}
            onChange={(e) => setSelectedTaskId(e.target.value)}
            className="rounded border border-borderSubtle bg-slatePanel px-3 py-1.5 text-xs text-slate-200 font-mono"
          >
            {tasks.map((t) => (
              <option key={t.id} value={t.id}>
                {t.title} ({t.status})
              </option>
            ))}
          </select>
        </div>
      </div>

      {graph && (
        <>
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-borderSubtle bg-slatePanel px-4 py-2.5 text-xs">
            <span className="font-semibold text-slate-200">{graph.task.title}</span>
            <StatusBadge label={graph.task.status} />
            <span className="text-slate-400 ml-auto font-mono text-[11px]">
              Nodes: {graph.nodes.length} | Edges: {graph.edges.length}
            </span>
          </div>
          <DeagFlowGraph graph={graph} />
        </>
      )}
    </div>
  );
}

export default function ProvenancePage() {
  return (
    <Suspense fallback={<div className="text-xs font-mono text-slate-400">Initializing DEAG viewer...</div>}>
      <ProvenanceInner />
    </Suspense>
  );
}

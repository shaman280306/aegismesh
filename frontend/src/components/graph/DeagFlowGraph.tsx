"use client";

import React, { useMemo, useState } from "react";
import {
  Background,
  Controls,
  Edge,
  Handle,
  MarkerType,
  MiniMap,
  Node,
  NodeProps,
  Position,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import dagre from "@dagrejs/dagre";
import type { DeagGraphResponse } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { X } from "lucide-react";

function CustomDeagNode({ data }: NodeProps) {
  const kind = String(data.kind || "NODE");
  const tainted = Boolean(data.tainted);
  const execStatus = data.execution_status ? String(data.execution_status) : null;
  const mutated = Boolean(data.state_mutated);

  let borderClass = "border-borderSubtle bg-slatePanel";
  if (tainted || execStatus === "BLOCKED_BY_POLICY") {
    borderClass = "border-crimsonBlocked/60 bg-crimsonBlocked/5";
  } else if (execStatus === "EXECUTED" || mutated) {
    borderClass = "border-emeraldVerified/60 bg-emeraldVerified/5";
  } else if (kind === "AGENT") {
    borderClass = "border-cyanAccent/40 bg-slatePanel";
  } else if (kind === "PRINCIPAL" || kind === "TASK") {
    borderClass = "border-cobaltAccent/50 bg-slatePanel";
  }

  return (
    <div className={`min-w-[200px] max-w-[240px] rounded-lg border px-3 py-2.5 shadow-lg ${borderClass}`}>
      <Handle type="target" position={Position.Left} className="!bg-cyanAccent !w-2 !h-2" />
      <div className="flex items-center justify-between gap-2 mb-1">
        <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
          {String(data.role_type || kind)}
        </span>
        {tainted && <StatusBadge label="TAINTED" />}
        {execStatus && <StatusBadge label={execStatus} />}
        {kind === "RESOURCE" && data.before_state_hash ? (
          <StatusBadge label={mutated ? "MUTATED" : "UNCHANGED"} />
        ) : null}
      </div>
      <div className="text-xs font-semibold text-slate-100 truncate">{String(data.label)}</div>
      {data.identity_uri ? (
        <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">{String(data.identity_uri)}</div>
      ) : null}
      <Handle type="source" position={Position.Right} className="!bg-cyanAccent !w-2 !h-2" />
    </div>
  );
}

const NODE_TYPES = {
  principalNode: CustomDeagNode,
  taskNode: CustomDeagNode,
  agentNode: CustomDeagNode,
  executionNode: CustomDeagNode,
  resourceNode: CustomDeagNode,
};

function layoutGraph(rawNodes: DeagGraphResponse["nodes"], rawEdges: DeagGraphResponse["edges"]) {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: "LR", nodesep: 45, ranksep: 90 });

  for (const n of rawNodes) {
    g.setNode(n.id, { width: 230, height: 74 });
  }
  for (const e of rawEdges) {
    g.setEdge(e.source, e.target);
  }
  dagre.layout(g);

  const nodes: Node[] = rawNodes.map((n) => {
    const pos = g.node(n.id);
    return {
      id: n.id,
      type: n.type in NODE_TYPES ? n.type : "agentNode",
      position: { x: (pos?.x ?? 0) - 115, y: (pos?.y ?? 0) - 37 },
      data: n.data,
    };
  });

  const edges: Edge[] = rawEdges.map((e) => {
    const labelStr = String(e.label || "");
    const integrity = String(e.data?.integrity_label || "");
    const status = String(e.data?.status || e.data?.execution_status || "");
    let stroke = "#3B82F6";
    let animated = false;

    if (integrity === "TAINTED_INJECTION" || status === "REJECTED" || status === "BLOCKED_BY_POLICY") {
      stroke = "#EF4444";
      animated = true;
    } else if (integrity === "UNTRUSTED_EXTERNAL") {
      stroke = "#F59E0B";
    } else if (integrity === "VERIFIED_INTERNAL" || e.data?.state_mutated === true || status === "EXECUTED") {
      stroke = "#10B981";
    } else if (integrity === "TRUSTED_PRINCIPAL") {
      stroke = "#06B6D4";
    }

    return {
      id: e.id,
      source: e.source,
      target: e.target,
      label: labelStr,
      animated,
      style: { stroke, strokeWidth: 1.8, strokeDasharray: status === "REJECTED" ? "5 4" : undefined },
      labelStyle: { fill: "#cbd5e1", fontSize: 10, fontFamily: "monospace" },
      labelBgStyle: { fill: "#0F1623", fillOpacity: 0.9 },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke },
      data: e.data,
    };
  });

  return { nodes, edges };
}

export function DeagFlowGraph({ graph }: { graph: DeagGraphResponse }) {
  const [selected, setSelected] = useState<{ title: string; payload: Record<string, unknown> } | null>(null);

  const { nodes, edges } = useMemo(() => layoutGraph(graph.nodes, graph.edges), [graph]);

  return (
    <div className="relative h-[560px] w-full rounded-lg border border-borderSubtle bg-obsidian overflow-hidden">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        fitView
        onNodeClick={(_e, node) =>
          setSelected({ title: `Node: ${String(node.data?.label || node.id)}`, payload: node.data as Record<string, unknown> })
        }
        onEdgeClick={(_e, edge) =>
          setSelected({ title: `Edge: ${String(edge.label || edge.id)}`, payload: (edge.data || {}) as Record<string, unknown> })
        }
      >
        <Background color="#1E293B" gap={20} />
        <Controls className="!bg-slatePanel !border-borderSubtle !text-slate-200" />
        <MiniMap
          nodeColor={(n) => (n.data?.tainted ? "#EF4444" : "#06B6D4")}
          maskColor="rgba(9, 13, 22, 0.75)"
          className="!bg-slatePanel !border-borderSubtle"
        />
      </ReactFlow>

      {selected && (
        <div className="absolute top-3 right-3 bottom-3 w-80 rounded-lg border border-borderSubtle bg-slatePanel/95 backdrop-blur p-4 overflow-y-auto shadow-2xl z-10">
          <div className="flex items-center justify-between mb-3">
            <h4 className="text-xs font-semibold text-cyanAccent truncate">{selected.title}</h4>
            <button onClick={() => setSelected(null)} className="text-slate-400 hover:text-slate-200">
              <X className="h-4 w-4" />
            </button>
          </div>
          <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all bg-obsidian p-3 rounded border border-borderSubtle">
            {JSON.stringify(selected.payload, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}

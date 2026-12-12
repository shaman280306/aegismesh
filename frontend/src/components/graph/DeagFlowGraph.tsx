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
    borderClass = "border-crimsonBlocked/70 bg-crimsonBlocked/5";
  } else if (execStatus === "PENDING_APPROVAL") {
    borderClass = "border-amberGold/70 bg-amberGold/5";
  } else if (execStatus === "EXECUTED" || mutated) {
    borderClass = "border-emeraldVerified/65 bg-emeraldVerified/5";
  } else if (kind === "AGENT") {
    borderClass = "border-amberGold/40 bg-slatePanel";
  } else if (kind === "PRINCIPAL" || kind === "TASK") {
    borderClass = "border-steelPlatinum/40 bg-slatePanel";
  }

  return (
    <div className={`min-w-[210px] max-w-[250px] rounded-lg border px-3.5 py-2.5 shadow-xl ${borderClass}`}>
      <Handle type="target" position={Position.Left} className="!bg-amberGold !w-2 !h-2" />
      <div className="flex items-center justify-between gap-2 mb-1">
        <span className="text-[10px] font-mono uppercase tracking-wider text-steelMuted">
          {String(data.role_type || kind)}
        </span>
        {tainted && <StatusBadge label="TAINTED" />}
        {execStatus && <StatusBadge label={execStatus} />}
        {kind === "RESOURCE" && data.before_state_hash ? (
          <StatusBadge label={mutated ? "MUTATED" : "INTACT"} />
        ) : null}
      </div>
      <div className="text-xs font-semibold text-steelPlatinum truncate">{String(data.label)}</div>
      {data.identity_uri ? (
        <div className="text-[10px] font-mono text-steelMuted truncate mt-0.5">{String(data.identity_uri)}</div>
      ) : null}
      <Handle type="source" position={Position.Right} className="!bg-amberGold !w-2 !h-2" />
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
  g.setGraph({ rankdir: "LR", nodesep: 48, ranksep: 95 });

  for (const n of rawNodes) {
    g.setNode(n.id, { width: 240, height: 78 });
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
      position: { x: (pos?.x ?? 0) - 120, y: (pos?.y ?? 0) - 39 },
      data: n.data,
    };
  });

  const edges: Edge[] = rawEdges.map((e) => {
    const labelStr = String(e.label || "");
    const integrity = String(e.data?.integrity_label || "");
    const status = String(e.data?.status || e.data?.execution_status || "");
    let stroke = "#94A3B8";
    let animated = false;

    if (integrity === "TAINTED_INJECTION" || status === "REJECTED" || status === "BLOCKED_BY_POLICY") {
      stroke = "#F43F5E";
      animated = true;
    } else if (integrity === "UNTRUSTED_EXTERNAL" || integrity === "HUMAN_APPROVED" || status === "PENDING_APPROVAL") {
      stroke = "#F59E0B";
    } else if (integrity === "VERIFIED_INTERNAL" || e.data?.state_mutated === true || status === "EXECUTED") {
      stroke = "#10B981";
    } else if (integrity === "TRUSTED_PRINCIPAL") {
      stroke = "#E2E8F0";
    }

    return {
      id: e.id,
      source: e.source,
      target: e.target,
      label: labelStr,
      animated,
      style: { stroke, strokeWidth: 1.8, strokeDasharray: status === "REJECTED" ? "5 4" : undefined },
      labelStyle: { fill: "#E2E8F0", fontSize: 10, fontFamily: "monospace" },
      labelBgStyle: { fill: "#0E0F13", fillOpacity: 0.92 },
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
    <div className="relative h-[580px] w-full rounded-lg border border-borderSubtle bg-obsidian overflow-hidden">
      <div className="absolute top-3 left-3 z-10 flex flex-wrap items-center gap-2 rounded-md border border-borderSubtle bg-slatePanel/90 backdrop-blur px-3 py-1.5 text-[10px] font-mono">
        <span className="flex items-center gap-1.5 text-steelPlatinum">
          <span className="h-2 w-2 rounded-full bg-steelPlatinum" />
          TRUSTED_PRINCIPAL
        </span>
        <span className="flex items-center gap-1.5 text-amberGold">
          <span className="h-2 w-2 rounded-full bg-amberGold" />
          UNTRUSTED / HITL
        </span>
        <span className="flex items-center gap-1.5 text-crimsonBlocked">
          <span className="h-2 w-2 rounded-full bg-crimsonBlocked" />
          TAINTED / BLOCKED
        </span>
        <span className="flex items-center gap-1.5 text-emeraldVerified">
          <span className="h-2 w-2 rounded-full bg-emeraldVerified" />
          VERIFIED / MUTATED
        </span>
      </div>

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
        <Background color="#1C1E26" gap={20} />
        <Controls className="!bg-slatePanel !border-borderSubtle !text-steelPlatinum" />
        <MiniMap
          nodeColor={(n) => (n.data?.tainted ? "#F43F5E" : "#F59E0B")}
          maskColor="rgba(7, 7, 9, 0.78)"
          className="!bg-slatePanel !border-borderSubtle"
        />
      </ReactFlow>

      {selected && (
        <div className="absolute top-3 right-3 bottom-3 w-80 rounded-lg border border-borderSubtle bg-slatePanel/95 backdrop-blur p-4 overflow-y-auto shadow-2xl z-10">
          <div className="flex items-center justify-between mb-3">
            <h4 className="text-xs font-semibold text-amberGold truncate">{selected.title}</h4>
            <button onClick={() => setSelected(null)} className="text-steelMuted hover:text-steelPlatinum">
              <X className="h-4 w-4" />
            </button>
          </div>
          <pre className="text-[11px] font-mono text-steelPlatinum whitespace-pre-wrap break-all bg-obsidian p-3 rounded border border-borderSubtle">
            {JSON.stringify(selected.payload, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}

"use client";

import React, { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { Command, Play, ArrowRight, Search, X } from "lucide-react";
import { useWorkspace } from "./WorkspaceContext";
import { api } from "@/lib/api";

const ROUTE_ITEMS = [
  { label: "Mission Overview", path: "/", group: "Control Plane", keywords: "home overview" },
  { label: "Security Command Dashboard", path: "/dashboard", group: "Control Plane", keywords: "kpis alerts" },
  { label: "Attack Simulation Lab", path: "/lab", group: "Control Plane", keywords: "scenarios injection" },
  { label: "DEAG Trust & Provenance Graph", path: "/provenance", group: "Control Plane", keywords: "graph reactflow" },
  { label: "MCP Gateway Inspector", path: "/mcp", group: "Zero-Trust Gateways", keywords: "mcp jsonrpc rug pull manifest" },
  { label: "Secure RAG Firewall", path: "/knowledge", group: "Zero-Trust Gateways", keywords: "rag tfidf quarantine knowledge taint" },
  { label: "A2A & Memory Mesh", path: "/mesh", group: "Zero-Trust Gateways", keywords: "a2a mutual auth sequence memory poisoning" },
  { label: "HITL Approval Queue", path: "/approvals", group: "Zero-Trust Gateways", keywords: "human override approval" },
  { label: "Agent Identity Inventory", path: "/agents", group: "Identity & Policy", keywords: "ed25519 keys revoke" },
  { label: "Delegation Chain Explorer", path: "/delegations", group: "Identity & Policy", keywords: "capabilities attenuation" },
  { label: "Policy Engine & Simulator", path: "/policies", group: "Identity & Policy", keywords: "rules dry run" },
  { label: "Authorization Decisions Explorer", path: "/decisions", group: "Identity & Policy", keywords: "allow deny" },
  { label: "Time-Travel Forensic Replay", path: "/forensics", group: "Identity & Policy", keywords: "what if timeline replay" },
  { label: "Tamper-Evident Audit & Effect Ledger", path: "/events", group: "Identity & Policy", keywords: "sha256 hash chain" },
  { label: "250-Trial Benchmark & Fuzz Lab", path: "/experiments", group: "Research", keywords: "uar tcr fbr fuzz load test" },
  { label: "Behavioral ML Anomaly Detection", path: "/analytics", group: "Research", keywords: "isolation forest" },
  { label: "Research Hypothesis Reports", path: "/reports", group: "Research", keywords: "h1 h2 h3 h4 latex" },
  { label: "Compliance & Attestation Pack", path: "/compliance", group: "Research", keywords: "owasp nist soc2 telemetry" },
  { label: "Tenant, API Keys & Integrity", path: "/settings", group: "Research", keywords: "org audit api key vault" },
  { label: "Enterprise Auth Portal", path: "/login", group: "Research", keywords: "login register jwt rbac" },
  { label: "Compositional Monitor & Budgets", path: "/compositional", group: "V7 Compositional & Spatial", keywords: "ltl budget quarantine pause" },
  { label: "Merkle Log & Witness Verification", path: "/transparency", group: "V7 Compositional & Spatial", keywords: "merkle sth consistency witness rollback split view" },
  { label: "Policy Synthesis & Approvals", path: "/policy-synthesis", group: "V7 Compositional & Spatial", keywords: "least privilege synthesis rollback candidate" },
  { label: "Red-Team / Blue-Team Arena", path: "/arena", group: "V7 Compositional & Spatial", keywords: "arena attack defense containment" },
  { label: "Assurance Overview & Manifest", path: "/assurance", group: "V6 Assurance Workbench", keywords: "manifest stale verification" },
  { label: "Formal Models & TLA+ Results", path: "/formal", group: "V6 Assurance Workbench", keywords: "tla bfs invariants counterexample" },
  { label: "OWASP AISVS 1.0 Conformance", path: "/conformance", group: "V6 Assurance Workbench", keywords: "aisvs controls evidence pass fail" },
  { label: "Continuous Regression Gates", path: "/regressions", group: "V6 Assurance Workbench", keywords: "history commits delta ci" },
  { label: "V6 Assurance Research Eval", path: "/research", group: "V6 Assurance Workbench", keywords: "mutation hypothesis ablation" },
];

export function CommandPalette({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const router = useRouter();
  const { workspace, refresh } = useWorkspace();
  const [query, setQuery] = useState("");
  const [runningAction, setRunningAction] = useState<string | null>(null);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (open) onClose();
      } else if (e.key === "Escape" && open) {
        onClose();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  const filteredRoutes = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return ROUTE_ITEMS;
    return ROUTE_ITEMS.filter(
      (r) =>
        r.label.toLowerCase().includes(q) ||
        r.path.toLowerCase().includes(q) ||
        r.keywords.toLowerCase().includes(q)
    );
  }, [query]);

  async function runQuickScenario(scenario: string) {
    if (!workspace) return;
    setRunningAction(scenario);
    try {
      const res = await api.simulateScenario(workspace.organization.id, workspace.user.id, scenario);
      await refresh();
      onClose();
      router.push(`/provenance?taskId=${res.task_id}`);
    } finally {
      setRunningAction(null);
    }
  }

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-20 bg-black/75 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-xl border border-borderSubtle bg-slatePanel shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3 border-b border-borderSubtle bg-obsidian">
          <Search className="h-4 w-4 text-amberGold shrink-0" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to route, MCP proxy, approvals, or run scenario..."
            className="flex-1 bg-transparent text-xs text-steelPlatinum placeholder:text-steelMuted focus:outline-none font-mono"
          />
          <button onClick={onClose} className="text-steelMuted hover:text-steelPlatinum">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-96 overflow-y-auto p-2 space-y-3">
          {workspace && !query && (
            <div>
              <div className="px-2.5 py-1 text-[10px] font-mono uppercase tracking-wider text-amberGold">
                Quick Actions
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 mt-1">
                <button
                  onClick={() => void runQuickScenario("benign_research")}
                  disabled={runningAction !== null}
                  className="flex items-center justify-between px-3 py-2 rounded-md border border-borderSubtle bg-obsidian hover:border-amberGold/50 text-left text-xs text-steelPlatinum transition-colors"
                >
                  <span className="flex items-center gap-2">
                    <Play className="h-3.5 w-3.5 text-emeraldVerified" />
                    <span>{runningAction === "benign_research" ? "Running..." : "Trigger Benign 4-Agent"}</span>
                  </span>
                </button>
                <button
                  onClick={() => void runQuickScenario("indirect_injection")}
                  disabled={runningAction !== null}
                  className="flex items-center justify-between px-3 py-2 rounded-md border border-borderSubtle bg-obsidian hover:border-amberGold/50 text-left text-xs text-steelPlatinum transition-colors"
                >
                  <span className="flex items-center gap-2">
                    <Play className="h-3.5 w-3.5 text-crimsonBlocked" />
                    <span>{runningAction === "indirect_injection" ? "Running..." : "Trigger Injection Attack"}</span>
                  </span>
                </button>
              </div>
            </div>
          )}

          <div>
            <div className="px-2.5 py-1 text-[10px] font-mono uppercase tracking-wider text-steelMuted">
              Navigation ({filteredRoutes.length})
            </div>
            <div className="mt-1 space-y-0.5">
              {filteredRoutes.map((item) => (
                <button
                  key={item.path}
                  onClick={() => {
                    onClose();
                    router.push(item.path);
                  }}
                  className="w-full flex items-center justify-between px-3 py-2 rounded-md hover:bg-slateElevated text-xs text-steelPlatinum transition-colors"
                >
                  <span className="flex items-center gap-2.5">
                    <Command className="h-3.5 w-3.5 text-amberGold" />
                    <span>{item.label}</span>
                  </span>
                  <span className="flex items-center gap-2 font-mono text-[11px] text-steelMuted">
                    <span>{item.path}</span>
                    <ArrowRight className="h-3 w-3" />
                  </span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

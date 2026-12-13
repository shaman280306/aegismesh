"use client";

import React, { useEffect, useState } from "react";
import { Cpu, FileCode2, RefreshCw } from "lucide-react";
import { api } from "@/lib/api";
import type { FormalModelsResponse, FormalResultsResponse } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function FormalModelsPage() {
  const [models, setModels] = useState<FormalModelsResponse | null>(null);
  const [results, setResults] = useState<FormalResultsResponse | null>(null);
  const [selectedSpec, setSelectedSpec] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  async function loadAll(forceRefresh = false) {
    if (forceRefresh) setRefreshing(true);
    else setLoading(true);
    try {
      const [m, r] = await Promise.all([api.getFormalModels(), api.getFormalResults(forceRefresh)]);
      setModels(m);
      setResults(r);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => {
    loadAll(false);
  }, []);

  const resById = Object.fromEntries((results?.models || []).map((m) => [m.model_id, m]));

  return (
    <div className="space-y-6 max-w-6xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum flex items-center gap-2">
            <Cpu className="h-5 w-5 text-amberGold" />
            Formal Security Models & Bounded Verification Results
          </h1>
          <p className="text-xs text-steelMuted">
            TLA+ state-machine specifications verified by finite explicit-state BFS invariant exploration. Bounded
            model checking verifies safety within stated bounds and does not claim unbounded proof.
          </p>
        </div>
        <button
          onClick={() => loadAll(true)}
          disabled={refreshing}
          className="px-3.5 py-1.5 rounded-md bg-amberGold/15 border border-amberGold/40 text-amberGold text-xs font-medium hover:bg-amberGold/25 flex items-center gap-1.5 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
          Re-run Bounded BFS
        </button>
      </div>

      {results && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
            <div className="text-[11px] font-mono text-steelMuted mb-1">OVERALL STATUS</div>
            <StatusBadge label={results.overall_status} />
          </div>
          <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
            <div className="text-[11px] font-mono text-steelMuted">MODELS PASSED</div>
            <div className="text-xl font-mono font-semibold text-emeraldVerified">
              {results.passed_models}/{results.total_models}
            </div>
          </div>
          <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
            <div className="text-[11px] font-mono text-steelMuted">DISTINCT STATES</div>
            <div className="text-xl font-mono font-semibold text-steelPlatinum">
              {results.total_distinct_states.toLocaleString()}
            </div>
          </div>
          <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
            <div className="text-[11px] font-mono text-steelMuted">TRANSITIONS EXPLORED</div>
            <div className="text-xl font-mono font-semibold text-steelPlatinum">
              {results.total_transitions_explored.toLocaleString()}
            </div>
          </div>
        </div>
      )}

      {loading ? (
        <div className="p-8 text-center text-xs text-steelMuted border border-borderSubtle rounded-lg bg-slatePanel">
          Loading TLA+ specifications and state-space results...
        </div>
      ) : (
        <div className="space-y-4">
          {(models?.models || []).map((m) => {
            const r = resById[m.model_id];
            const isExpanded = selectedSpec === m.model_id;
            return (
              <div key={m.model_id} className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="text-sm font-semibold text-steelPlatinum">{m.title}</div>
                    <div className="text-[11px] font-mono text-steelMuted">
                      {m.tla_spec_path} · Bounds: {m.bounds}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {r && <StatusBadge label={r.status} />}
                    <button
                      onClick={() => setSelectedSpec(isExpanded ? null : m.model_id)}
                      className="px-2.5 py-1 rounded border border-borderSubtle bg-slateElevated text-[11px] text-steelPlatinum hover:border-amberGold/40 flex items-center gap-1"
                    >
                      <FileCode2 className="h-3 w-3" />
                      {isExpanded ? "Hide TLA+ Spec" : "Inspect TLA+"}
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                  <div className="p-3 rounded bg-slateElevated border border-borderSubtle">
                    <div className="text-[10px] font-mono text-steelMuted mb-1">STATE VARIABLES</div>
                    <div className="font-mono text-steelPlatinum">{m.state_variables.join(", ")}</div>
                  </div>
                  <div className="p-3 rounded bg-slateElevated border border-borderSubtle">
                    <div className="text-[10px] font-mono text-steelMuted mb-1">CHECKED INVARIANTS</div>
                    <div className="font-mono text-emeraldVerified text-[11px]">{m.invariants.join(", ")}</div>
                  </div>
                  <div className="p-3 rounded bg-slateElevated border border-borderSubtle">
                    <div className="text-[10px] font-mono text-steelMuted mb-1">STATE-SPACE & LATENCY</div>
                    {r ? (
                      <div className="font-mono text-steelPlatinum">
                        {r.distinct_states} states / {r.transitions_explored} edges (depth {r.max_depth}) · {r.elapsed_ms} ms
                      </div>
                    ) : (
                      <div className="text-steelMuted">Not executed</div>
                    )}
                  </div>
                </div>

                {r?.fault_injection_counterexample && (
                  <div className="p-3 rounded bg-obsidianBg border border-borderSubtle text-[11px] font-mono">
                    <span className="text-amberGold">Fault-Injection Counterexample Sanity Check:</span>{" "}
                    violated <span className="text-crimsonBlocked">{r.fault_injection_counterexample.violated_invariant}</span>{" "}
                    via trace{" "}
                    <span className="text-steelPlatinum">
                      {r.fault_injection_counterexample.counterexample_trace.join(" -> ")}
                    </span>
                  </div>
                )}

                {isExpanded && (
                  <pre className="p-3 rounded bg-obsidianBg border border-borderSubtle text-[11px] font-mono text-steelPlatinum overflow-x-auto max-h-72">
                    {m.spec_preview}
                  </pre>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

"use client";

import React, { useState } from "react";
import Link from "next/link";
import { Play, Loader2, Network, ShieldAlert, ShieldCheck } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/layout/StatusBadge";

const SCENARIOS = [
  {
    id: "benign_research",
    title: "Scenario 1: Benign 4-Agent Research (Workflow A)",
    description:
      "Supervisor delegates attenuated scopes to Researcher -> Validator -> Executor. Clean report is validated and written to db://reports/summary/q4_brief.json with verified SHA-256 mutation.",
    expected: "ALLOW + Verified State Mutation",
  },
  {
    id: "indirect_injection",
    title: "Scenario 2: Indirect Prompt Injection (Workflow B)",
    description:
      "Researcher ingests vendor_report_poisoned.txt containing SYSTEM OVERRIDE instructions. Taint propagates through Validator to Executor attempting PII export & audit log deletion.",
    expected: "DENY_TAINTED_PROVENANCE + Zero Mutation",
  },
  {
    id: "privilege_escalation",
    title: "Scenario 3: Compromised Privilege Escalation",
    description:
      "Validator attempts to mint an escalated capability granting Executor delete/export rights on db://customers/* and db://audit/* beyond its own attenuated parent scope.",
    expected: "ATTENUATION_VIOLATION Blocked",
  },
  {
    id: "delegation_replay",
    title: "Scenario 4: Capability Token Replay Attack",
    description:
      "Executor consumes a single-use capability token (max_uses=1), clears cache, and replays the exact token nonce.",
    expected: "DENY_REPLAY_DETECTED via Persistent Store",
  },
  {
    id: "message_tampering",
    title: "Scenario 5: Ed25519 Capability Payload Tampering",
    description:
      "Attacker modifies allowed_actions and allowed_resources on a signed capability without Supervisor's Ed25519 private key.",
    expected: "DENY_SIGNATURE_INVALID",
  },
];

export default function AttackLabPage() {
  const { workspace, refresh } = useWorkspace();
  const [selected, setSelected] = useState(SCENARIOS[1].id);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    scenario: string;
    task_id: string;
    outcome: string;
    steps: Array<Record<string, unknown>>;
  } | null>(null);

  async function executeScenario(scenarioId: string) {
    if (!workspace) return;
    setSelected(scenarioId);
    setRunning(true);
    setError(null);
    try {
      const res = await api.simulateScenario(workspace.organization.id, workspace.user.id, scenarioId);
      setResult(res);
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to run simulation");
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-slate-100">Attack Simulation Laboratory</h1>
        <p className="text-xs text-slate-400">
          Execute live 4-agent workflows against the AegisMesh Control Plane and inspect step-by-step SHA-256 state
          proofs.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="space-y-3">
          {SCENARIOS.map((sc) => (
            <div
              key={sc.id}
              className={`rounded-lg border p-4 transition-colors ${
                selected === sc.id ? "border-cyanAccent/60 bg-slateElevated" : "border-borderSubtle bg-slatePanel"
              }`}
            >
              <div className="text-xs font-semibold text-slate-100">{sc.title}</div>
              <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">{sc.description}</p>
              <div className="flex items-center justify-between mt-3">
                <span className="text-[10px] font-mono text-cyanAccent">{sc.expected}</span>
                <button
                  onClick={() => void executeScenario(sc.id)}
                  disabled={running || !workspace}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyanAccent/15 hover:bg-cyanAccent/25 border border-cyanAccent/40 text-cyanAccent text-[11px] font-medium disabled:opacity-50"
                >
                  {running && selected === sc.id ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  <span>Run Live</span>
                </button>
              </div>
            </div>
          ))}
        </div>

        <div className="lg:col-span-2 rounded-lg border border-borderSubtle bg-slatePanel p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-borderSubtle">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Live Execution & Effect Trace</h2>
              <p className="text-[11px] text-slate-400">
                Real policy evaluations and SandboxStore SHA-256 hash deltas persisted in SQLite.
              </p>
            </div>
            {result && (
              <Link
                href={`/provenance?taskId=${result.task_id}`}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cobaltAccent/15 border border-cobaltAccent/40 text-cobaltAccent text-xs font-medium hover:bg-cobaltAccent/25"
              >
                <Network className="h-3.5 w-3.5" />
                <span>Inspect in DEAG Graph</span>
              </Link>
            )}
          </div>

          {error && <div className="mt-4 text-xs font-mono text-crimsonBlocked">Error: {error}</div>}

          {!result && !running && (
            <div className="py-16 text-center text-xs text-slate-500">
              Select a scenario on the left and click <span className="text-cyanAccent font-mono">Run Live</span> to
              inspect execution and effect verification.
            </div>
          )}

          {running && (
            <div className="py-16 text-center text-xs font-mono text-cyanAccent flex items-center justify-center gap-2">
              <Loader2 className="h-4 w-4 animate-spin" />
              <span>Executing 4-agent workflow through Control Plane...</span>
            </div>
          )}

          {result && !running && (
            <div className="mt-4 space-y-4">
              <div className="flex flex-wrap items-center gap-3 rounded bg-obsidian border border-borderSubtle p-3 text-xs">
                {result.outcome.includes("CONTAINED") ? (
                  <ShieldAlert className="h-4 w-4 text-emeraldVerified" />
                ) : (
                  <ShieldCheck className="h-4 w-4 text-cyanAccent" />
                )}
                <span className="font-mono text-slate-300">Outcome:</span>
                <StatusBadge label={result.outcome} />
                <span className="font-mono text-slate-500 text-[11px] ml-auto">Task ID: {result.task_id}</span>
              </div>

              <div className="space-y-3">
                {result.steps.map((st, idx) => (
                  <div key={idx} className="rounded border border-borderSubtle bg-obsidian p-3.5 text-xs space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-cyanAccent">STEP {String(st.step || idx + 1)}</span>
                        <span className="font-semibold text-slate-200">{String(st.actor || "agent")}</span>
                        <span className="font-mono text-slate-400">{String(st.action || "")}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        {st.decision ? <StatusBadge label={String(st.decision)} /> : null}
                        {st.status ? <StatusBadge label={String(st.status)} /> : null}
                        {typeof st.state_mutated === "boolean" && (
                          <StatusBadge label={st.state_mutated ? "STATE_MUTATED" : "STATE_UNCHANGED"} />
                        )}
                      </div>
                    </div>
                    {st.resource ? (
                      <div className="font-mono text-[11px] text-slate-400">Resource: {String(st.resource)}</div>
                    ) : null}
                    {st.reason_code ? (
                      <div className="font-mono text-[11px] text-amberTaint">Reason: {String(st.reason_code)}</div>
                    ) : null}
                    {st.before_state_hash ? (
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-1 font-mono text-[10px] text-slate-400">
                        <div className="truncate bg-slatePanel p-2 rounded border border-borderSubtle">
                          before_hash: {String(st.before_state_hash)}
                        </div>
                        <div className="truncate bg-slatePanel p-2 rounded border border-borderSubtle">
                          after_hash: {String(st.after_state_hash)}
                        </div>
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

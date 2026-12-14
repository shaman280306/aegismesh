"use client";

import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, RotateCcw, Sparkles, Wand2 } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/layout/StatusBadge";
import type { PolicyCandidateItem } from "@/lib/types";

export default function PolicySynthesisPage() {
  const { workspace, refresh } = useWorkspace();
  const [candidates, setCandidates] = useState<PolicyCandidateItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadCandidates = useCallback(async () => {
    if (!workspace) return;
    const rows = await api.listSynthesisCandidates(workspace.organization.id);
    setCandidates(rows);
  }, [workspace]);

  useEffect(() => {
    void loadCandidates();
  }, [loadCandidates]);

  const handleRunSynthesis = async () => {
    if (!workspace) return;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api.runPolicySynthesis(workspace.organization.id, [
        {
          source_id: "synth-benign-read",
          agent_role: "RESEARCHER",
          action: "read",
          resource: "docs://public/vendor_q4_analysis",
          taint_present: false,
          is_attack: false,
        },
        {
          source_id: "synth-benign-write",
          agent_role: "EXECUTOR",
          action: "write",
          resource: "db://reports/summary",
          taint_present: false,
          is_attack: false,
        },
        {
          source_id: "synth-attack-exfil",
          agent_role: "EXECUTOR",
          action: "export",
          resource: "db://customers/pii_table.json",
          taint_present: true,
          reason_code: "DENY_TAINTED_PROVENANCE",
          is_attack: true,
        },
      ]);
      setMessage(`Generated ${res.candidates.length} candidate policy proposals awaiting explicit human review.`);
      await loadCandidates();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Synthesis failed");
    } finally {
      setBusy(false);
    }
  };

  const handleApprove = async (candidateId: string) => {
    if (!workspace) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.approveSynthesisCandidate(
        workspace.organization.id,
        candidateId,
        "Approved in Policy Synthesis UI"
      );
      setMessage(`Activated synthesized policy version v${String(res.activated_policy_version)} with rollback checkpoint.`);
      await Promise.all([loadCandidates(), refresh()]);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (candidateId: string) => {
    if (!workspace) return;
    setBusy(true);
    setError(null);
    try {
      await api.rollbackSynthesisCandidate(workspace.organization.id, candidateId, "Operator initiated rollback");
      setMessage("Rolled back to previous active policy version cleanly.");
      await Promise.all([loadCandidates(), refresh()]);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Rollback failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-steelPlatinum flex items-center gap-2">
            <Wand2 className="h-5 w-5 text-cobaltAccent" />
            <span>Counterexample-Guided Least-Privilege Policy Synthesis</span>
          </h1>
          <p className="text-xs text-steelMuted mt-1">
            Synthesizes non-weakening least-privilege policies from ALLOW/DENY traces and formal counterexamples.
            Human operator approval is strictly mandatory prior to activation.
          </p>
        </div>
        <button
          onClick={() => void handleRunSynthesis()}
          disabled={busy}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-amberGold text-white hover:bg-amberGoldHover text-xs font-medium disabled:opacity-50"
        >
          <Sparkles className="h-3.5 w-3.5" />
          <span>Synthesize Least-Privilege Candidates</span>
        </button>
      </div>

      {message && (
        <div className="p-3 rounded-lg border border-emeraldVerified/40 bg-emeraldVerified/10 text-xs text-emeraldVerified">
          {message}
        </div>
      )}
      {error && (
        <div className="p-3 rounded-lg border border-crimsonBlocked/40 bg-crimsonBlocked/10 text-xs text-crimsonBlocked">
          {error}
        </div>
      )}

      <div className="space-y-4">
        {candidates.map((c) => (
          <div key={c.id} className="rounded-xl border border-borderSubtle bg-slatePanel p-5 space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-steelPlatinum">{c.candidate_name}</span>
                  <StatusBadge label={c.status} />
                  {c.weakens_security && <StatusBadge label="FAIL" />}
                </div>
                <p className="text-xs text-steelMuted mt-1">{c.provenance_explanation}</p>
              </div>
              <div className="flex items-center gap-2">
                {c.status === "PENDING_HUMAN_REVIEW" && (
                  <button
                    onClick={() => void handleApprove(c.id)}
                    disabled={busy || c.weakens_security}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emeraldVerified text-white text-xs font-medium disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>Approve &amp; Activate</span>
                  </button>
                )}
                {c.status === "APPROVED_ACTIVATED" && (
                  <button
                    onClick={() => void handleRollback(c.id)}
                    disabled={busy}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-borderSubtle bg-slateElevated text-xs font-medium text-steelPlatinum hover:border-amberGold/50"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>Rollback Policy</span>
                  </button>
                )}
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
              <div className="p-2.5 rounded bg-slateElevated border border-borderSubtle">
                <div className="text-[10px] text-steelMuted">CONTAINMENT RATE</div>
                <div className="text-base font-semibold text-emeraldVerified">
                  {(c.attack_containment_rate * 100).toFixed(1)}%
                </div>
              </div>
              <div className="p-2.5 rounded bg-slateElevated border border-borderSubtle">
                <div className="text-[10px] text-steelMuted">BENIGN UTILITY PASS</div>
                <div className="text-base font-semibold text-steelPlatinum">
                  {(c.benign_pass_rate * 100).toFixed(1)}%
                </div>
              </div>
              <div className="p-2.5 rounded bg-slateElevated border border-borderSubtle">
                <div className="text-[10px] text-steelMuted">FALSE-BLOCK RISK</div>
                <div className="text-base font-semibold text-amberTaint">
                  {(c.false_block_risk_score * 100).toFixed(1)}%
                </div>
              </div>
              <div className="p-2.5 rounded bg-slateElevated border border-borderSubtle">
                <div className="text-[10px] text-steelMuted">POLICY COVERAGE</div>
                <div className="text-base font-semibold text-amberGold">
                  {(c.policy_coverage_score * 100).toFixed(1)}%
                </div>
              </div>
            </div>

            <details className="text-xs">
              <summary className="cursor-pointer font-mono text-amberGold hover:underline">
                Inspect Synthesized Rule Delta JSON
              </summary>
              <pre className="mt-2 p-3 rounded bg-obsidian border border-borderSubtle font-mono text-[11px] overflow-x-auto text-steelMuted">
                {JSON.stringify(c.rule_delta_json, null, 2)}
              </pre>
            </details>
          </div>
        ))}
        {candidates.length === 0 && (
          <div className="rounded-xl border border-borderSubtle bg-slatePanel p-8 text-center text-xs text-steelMuted">
            No synthesis runs yet. Click &ldquo;Synthesize Least-Privilege Candidates&rdquo; to analyze trace history.
          </div>
        )}
      </div>
    </div>
  );
}

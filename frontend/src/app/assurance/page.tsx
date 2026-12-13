"use client";

import React, { useEffect, useState } from "react";
import { AlertTriangle, Play, RefreshCw, ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";
import type { AssuranceStatusResponse, ConformanceControlsResponse } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function AssuranceOverviewPage() {
  const [status, setStatus] = useState<AssuranceStatusResponse | null>(null);
  const [controls, setControls] = useState<ConformanceControlsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [includeMutation, setIncludeMutation] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadData() {
    setLoading(true);
    setError(null);
    try {
      const [s, c] = await Promise.all([api.getAssuranceStatus(), api.getAssuranceControls()]);
      setStatus(s);
      setControls(c);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load assurance status");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, []);

  async function handleRun() {
    setRunning(true);
    setError(null);
    try {
      await api.runAssurance(includeMutation, 42);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Assurance run failed");
    } finally {
      setRunning(false);
    }
  }

  const manifest = status?.latest_manifest;
  const counts = controls?.summary_counts || {};

  return (
    <div className="space-y-6 max-w-6xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-amberGold" />
            Continuous Assurance Overview & Signed Manifest
          </h1>
          <p className="text-xs text-steelMuted">
            Tracks commit-linked verification runs, code-change staleness invalidation, and verified vs. unverified
            control coverage without upgrading missing evidence to PASS.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-1.5 text-xs text-steelMuted cursor-pointer">
            <input
              type="checkbox"
              checked={includeMutation}
              onChange={(e) => setIncludeMutation(e.target.checked)}
              className="accent-amberGold"
            />
            Include Mutation Suite (8 AST mutants)
          </label>
          <button
            onClick={loadData}
            disabled={loading || running}
            className="px-3 py-1.5 rounded-md border border-borderSubtle bg-slatePanel text-xs text-steelPlatinum hover:bg-slateElevated flex items-center gap-1.5"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <button
            onClick={handleRun}
            disabled={running}
            className="px-3.5 py-1.5 rounded-md bg-amberGold/15 border border-amberGold/40 text-amberGold text-xs font-medium hover:bg-amberGold/25 flex items-center gap-1.5 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {running ? "Running Assurance..." : "Run Verification Gate"}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg border border-crimsonBlocked/40 bg-crimsonBlocked/10 text-xs text-crimsonBlocked">
          {error}
        </div>
      )}

      {status?.is_stale && (
        <div className="p-4 rounded-lg border border-amberGold/40 bg-amberGold/10 flex items-start gap-3">
          <AlertTriangle className="h-4 w-4 text-amberGold shrink-0 mt-0.5" />
          <div className="space-y-1 text-xs">
            <div className="font-semibold text-amberGold">Assurance Evidence Invalidated / Stale</div>
            <ul className="list-disc pl-4 text-steelPlatinum space-y-0.5">
              {status.invalidated_reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
            {status.changed_security_files.length > 0 && (
              <div className="font-mono text-[11px] text-steelMuted pt-1">
                Modified files: {status.changed_security_files.join(", ")}
              </div>
            )}
          </div>
        </div>
      )}

      {loading ? (
        <div className="p-8 text-center text-xs text-steelMuted border border-borderSubtle rounded-lg bg-slatePanel">
          Loading assurance telemetry...
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[11px] font-mono text-steelMuted mb-1">ASSURANCE STATE</div>
              <StatusBadge label={status?.assurance_status || "UNVERIFIED_NO_RUN"} />
            </div>
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[11px] font-mono text-steelMuted">CONTROLS PASS</div>
              <div className="text-xl font-mono font-semibold text-emeraldVerified">{counts.PASS ?? 0}</div>
            </div>
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[11px] font-mono text-steelMuted">CONTROLS FAIL</div>
              <div className="text-xl font-mono font-semibold text-crimsonBlocked">{counts.FAIL ?? 0}</div>
            </div>
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[11px] font-mono text-steelMuted">INCONCLUSIVE / UNTESTED</div>
              <div className="text-xl font-mono font-semibold text-amberGold">
                {(counts.INCONCLUSIVE ?? 0) + (counts.NOT_TESTED ?? 0)}
              </div>
            </div>
            <div className="p-4 rounded-lg border border-borderSubtle bg-slatePanel">
              <div className="text-[11px] font-mono text-steelMuted">LIVE COMMIT</div>
              <div className="text-sm font-mono text-steelPlatinum truncate">
                {status?.live_git_commit} {status?.live_git_dirty ? "(dirty)" : "(clean)"}
              </div>
            </div>
          </div>

          {!manifest ? (
            <div className="p-6 rounded-lg border border-borderSubtle bg-slatePanel text-xs text-steelMuted">
              No completed assurance manifest exists yet for this repository state. Click{" "}
              <span className="text-amberGold font-mono">Run Verification Gate</span> to execute bounded formal checks,
              adversarial scenarios, and generate commit-bound evidence.
            </div>
          ) : (
            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-borderSubtle pb-3">
                <div>
                  <div className="text-xs font-semibold text-steelPlatinum">Latest Assurance Manifest</div>
                  <div className="text-[11px] font-mono text-steelMuted">
                    Run ID: {manifest.run_id} · Generated: {manifest.timestamp_utc}
                  </div>
                </div>
                <StatusBadge label={manifest.overall_status} />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
                <div className="p-3 rounded bg-slateElevated border border-borderSubtle space-y-1">
                  <div className="text-steelMuted text-[10px]">VERSIONS & REVISION</div>
                  <div>Project: {manifest.project_version} · Commit: {manifest.git_commit}</div>
                  <div>Policy: {manifest.policy_version}</div>
                  <div>Alembic Head: {manifest.migration_revision}</div>
                  <div>Formal Spec: {manifest.formal_model_version}</div>
                </div>
                <div className="p-3 rounded bg-slateElevated border border-borderSubtle space-y-1 break-all">
                  <div className="text-steelMuted text-[10px]">CRYPTOGRAPHIC ARTIFACT DIGESTS</div>
                  <div>Security Code SHA-256: {manifest.security_code_digest}</div>
                  <div>Lockfile SHA-256: {manifest.lockfile_hash}</div>
                  {Object.entries(manifest.evidence_artifact_hashes || {}).map(([k, v]) => (
                    <div key={k} className="text-[11px] text-steelMuted">
                      {k}: {String(v).slice(0, 24)}...
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

"use client";

import React, { useEffect, useState } from "react";
import { Activity, Download, FileCheck2, Printer } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { API_BASE, api } from "@/lib/api";
import type { ComplianceEvidencePack, TelemetrySummaryResponse } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function CompliancePage() {
  const { workspace } = useWorkspace();
  const [pack, setPack] = useState<ComplianceEvidencePack | null>(null);
  const [telemetry, setTelemetry] = useState<TelemetrySummaryResponse | null>(null);

  useEffect(() => {
    if (!workspace) return;
    Promise.all([api.getComplianceEvidencePack(workspace.organization.id), api.getTelemetrySummary()])
      .then(([p, t]) => {
        setPack(p);
        setTelemetry(t);
      })
      .catch(() => {});
  }, [workspace]);

  function downloadSignedJson() {
    if (!pack) return;
    const blob = new Blob([JSON.stringify(pack, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegismesh_compliance_pack_${pack.organization.slug}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6 max-w-6xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">Compliance Evidence Pack & OpenTelemetry Spans</h1>
          <p className="text-xs text-steelMuted">
            Cryptographically signed OWASP Agentic Top 10, NIST AI RMF, and SOC 2 Type II attestation bundle plus
            per-stage latency spans.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <a
            href={`${API_BASE}/metrics`}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded border border-borderSubtle bg-slatePanel hover:border-amberGold/40 text-xs text-steelPlatinum"
          >
            <Activity className="h-3.5 w-3.5 text-amberGold" />
            <span>Prometheus /metrics</span>
          </a>
          <button
            onClick={downloadSignedJson}
            disabled={!pack}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-amberGold/15 border border-amberGold/40 text-amberGold text-xs font-medium disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Download Signed JSON</span>
          </button>
          <button
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded border border-borderSubtle bg-slatePanel text-xs text-steelPlatinum"
          >
            <Printer className="h-3.5 w-3.5" />
            <span>Print Report</span>
          </button>
        </div>
      </div>

      {pack && (
        <>
          <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-emeraldVerified">
                <FileCheck2 className="h-4 w-4" />
                <span>Signed Compliance Attestation Bundle</span>
              </div>
              <StatusBadge label={pack.audit_integrity.valid ? "VALID" : "TAMPERED"} />
            </div>
            <div className="font-mono text-[11px] text-steelMuted break-all">
              bundle_hash (SHA-256): <span className="text-steelPlatinum">{pack.bundle_hash}</span>
            </div>
            <div className="font-mono text-[11px] text-steelMuted break-all">
              attestation_signature (HMAC-SHA256):{" "}
              <span className="text-amberGold">{pack.attestation_signature_hmac_sha256}</span>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2.5">
              <h2 className="text-xs font-mono font-semibold text-amberGold">OWASP AGENTIC TOP 10 (2026)</h2>
              {pack.frameworks.OWASP_AGENTIC_TOP_10_2026.map((c) => (
                <div key={c.control} className="rounded border border-borderSubtle bg-obsidian p-2.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-steelPlatinum">{c.control}</span>
                    <StatusBadge label={c.status} />
                  </div>
                  <div className="text-[11px] text-steelMuted">{c.evidence}</div>
                </div>
              ))}
            </div>

            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2.5">
              <h2 className="text-xs font-mono font-semibold text-amberGold">NIST AI RMF 1.0</h2>
              {pack.frameworks.NIST_AI_RMF_1_0.map((c) => (
                <div key={c.function} className="rounded border border-borderSubtle bg-obsidian p-2.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-steelPlatinum">{c.function}</span>
                    <StatusBadge label={c.status} />
                  </div>
                  <div className="text-[11px] text-steelMuted">{c.evidence}</div>
                </div>
              ))}
            </div>

            <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2.5">
              <h2 className="text-xs font-mono font-semibold text-amberGold">SOC 2 TYPE II</h2>
              {pack.frameworks.SOC_2_TYPE_II.map((c) => (
                <div
                  key={c.trust_criterion}
                  className="rounded border border-borderSubtle bg-obsidian p-2.5 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-steelPlatinum">{c.trust_criterion}</span>
                    <StatusBadge label={c.status} />
                  </div>
                  <div className="text-[11px] text-steelMuted">{c.evidence}</div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}

      {telemetry && (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-steelPlatinum">OpenTelemetry Stage Latency Breakdown</h2>
            <span className="font-mono text-xs text-amberGold">
              Spans Recorded: {telemetry.span_count} | Avg Total: {telemetry.avg_total_ms} ms
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs font-mono">
            {Object.entries(telemetry.avg_stage_latencies_ms).map(([stage, val]) => (
              <div key={stage} className="rounded border border-borderSubtle bg-obsidian p-3">
                <div className="text-[10px] text-steelMuted">{stage}</div>
                <div className="text-emeraldVerified mt-1">{val} ms</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

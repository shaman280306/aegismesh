"use client";

import React, { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";
import type { ConformanceControlsResponse } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function ConformancePage() {
  const [data, setData] = useState<ConformanceControlsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<string>("ALL");

  useEffect(() => {
    setLoading(true);
    api
      .getConformanceControls()
      .then(setData)
      .finally(() => setLoading(false));
  }, []);

  const filtered = (data?.controls || []).filter(
    (c) => filter === "ALL" || c.verification_result === filter
  );

  return (
    <div className="space-y-6 max-w-6xl">
      <div>
        <h1 className="text-lg font-semibold text-steelPlatinum flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-amberGold" />
          OWASP AISVS 1.0 Self-Assessment & Conformance Mapping
        </h1>
        <p className="text-xs text-steelMuted">
          Adapter-driven requirement evaluation distinguishing PASS, FAIL, NOT_TESTED, NOT_APPLICABLE, and INCONCLUSIVE.
        </p>
      </div>

      {data && (
        <div className="p-3.5 rounded-lg border border-amberGold/30 bg-amberGold/5 text-xs text-steelPlatinum">
          <span className="font-mono text-amberGold font-semibold">SCOPE DISCLAIMER:</span> {data.disclaimer} (Adapter:{" "}
          <span className="font-mono">{data.target_name}</span> · Mapping: <span className="font-mono">{data.mapping_version}</span>)
        </div>
      )}

      {data && (
        <div className="flex flex-wrap gap-2">
          {["ALL", "PASS", "FAIL", "INCONCLUSIVE", "NOT_TESTED", "NOT_APPLICABLE"].map((st) => (
            <button
              key={st}
              onClick={() => setFilter(st)}
              className={`px-3 py-1 rounded text-xs font-mono border ${
                filter === st
                  ? "border-amberGold bg-amberGold/15 text-amberGold"
                  : "border-borderSubtle bg-slatePanel text-steelMuted hover:text-steelPlatinum"
              }`}
            >
              {st} {st !== "ALL" ? `(${data.summary_counts[st] ?? 0})` : `(${data.controls.length})`}
            </button>
          ))}
        </div>
      )}

      {loading ? (
        <div className="p-8 text-center text-xs text-steelMuted border border-borderSubtle rounded-lg bg-slatePanel">
          Evaluating conformance controls against live artifacts...
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((c) => (
            <div key={c.control_id} className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-xs text-amberGold mr-2">{c.control_id}</span>
                  <span className="text-sm font-semibold text-steelPlatinum">{c.title}</span>
                </div>
                <StatusBadge label={c.verification_result} />
              </div>
              <p className="text-xs text-steelMuted">{c.requirement_description}</p>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-[11px] font-mono pt-1">
                <div className="p-2 rounded bg-slateElevated border border-borderSubtle">
                  <span className="text-steelMuted">SUBSYSTEM:</span> {c.applicable_subsystem}
                </div>
                <div className="p-2 rounded bg-slateElevated border border-borderSubtle">
                  <span className="text-steelMuted">METHOD:</span> {c.verification_method}
                </div>
                <div className="p-2 rounded bg-slateElevated border border-borderSubtle">
                  <span className="text-steelMuted">VERIFIED COMMIT:</span> {c.last_verified_commit}
                </div>
              </div>
              <div className="text-[11px] text-steelMuted">
                <span className="font-mono text-steelPlatinum">Observed Evidence:</span>{" "}
                {c.observed_evidence_refs.length > 0 ? (
                  <span className="font-mono text-emeraldVerified">{c.observed_evidence_refs.join(" · ")}</span>
                ) : (
                  <span className="font-mono text-amberGold">None recorded (cannot assert PASS)</span>
                )}
              </div>
              <div className="text-[11px] text-steelMuted">
                <span className="font-mono text-steelPlatinum">Limitations:</span> {c.limitations}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

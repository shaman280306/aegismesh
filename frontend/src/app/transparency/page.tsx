"use client";

import React, { useCallback, useEffect, useState } from "react";
import dynamic from "next/dynamic";
import { AlertTriangle, CheckCircle2, RefreshCw, ShieldCheck, TreePine } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import { StatusBadge } from "@/components/layout/StatusBadge";
import type {
  MerkleLeafItem,
  TransparencyCheckpointItem,
  TransparencyVerifyResponse,
  WitnessRecordItem,
} from "@/lib/types";

const MerkleTree3D = dynamic(
  () => import("@/components/spatial/MerkleTree3D").then((m) => m.MerkleTree3D),
  { ssr: false, loading: () => <div className="h-64 rounded-xl border border-borderSubtle bg-slatePanel animate-pulse" /> }
);

export default function TransparencyPage() {
  const { workspace } = useWorkspace();
  const [leaves, setLeaves] = useState<MerkleLeafItem[]>([]);
  const [checkpoints, setCheckpoints] = useState<TransparencyCheckpointItem[]>([]);
  const [witnesses, setWitnesses] = useState<WitnessRecordItem[]>([]);
  const [verifyRes, setVerifyRes] = useState<TransparencyVerifyResponse | null>(null);
  const [proofResult, setProofResult] = useState<Record<string, unknown> | null>(null);
  const [splitDemo, setSplitDemo] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAll = useCallback(async () => {
    if (!workspace) return;
    const orgId = workspace.organization.id;
    const [lv, ck, wt, ver] = await Promise.all([
      api.listMerkleLeaves(orgId),
      api.listTransparencyCheckpoints(orgId),
      api.listWitnessRecords(orgId),
      api.verifyTransparencyIntegrity(orgId),
    ]);
    setLeaves(lv);
    setCheckpoints(ck);
    setWitnesses(wt);
    setVerifyRes(ver);
  }, [workspace]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleCheckpoint = async () => {
    if (!workspace) return;
    setBusy(true);
    try {
      await api.createTransparencyCheckpoint(workspace.organization.id);
      await loadAll();
    } finally {
      setBusy(false);
    }
  };

  const handleInclusionProof = async (idx: number) => {
    if (!workspace) return;
    const res = await api.getInclusionProof(workspace.organization.id, idx);
    setProofResult(res);
  };

  const handleSplitViewDemo = async () => {
    const res = await api.simulateSplitViewDemo();
    setSplitDemo(res);
  };

  return (
    <div className="max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-steelPlatinum flex items-center gap-2">
            <TreePine className="h-5 w-5 text-emeraldVerified" />
            <span>RFC 6962 Merkle Transparency Log &amp; External Witnesses</span>
          </h1>
          <p className="text-xs text-steelMuted mt-1">
            Domain-separated SHA-256 Merkle tree (0x00 leaf / 0x01 node), dedicated Ed25519 Signed Tree Heads,
            inclusion/consistency proofs, and rollback/split-view detection.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => void handleCheckpoint()}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md bg-amberGold text-white hover:bg-amberGoldHover text-xs font-medium disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>Sync Audit &amp; Sign Checkpoint</span>
          </button>
          <button
            onClick={() => void handleSplitViewDemo()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-borderSubtle bg-slatePanel hover:border-crimsonBlocked/50 text-xs font-medium text-steelPlatinum"
          >
            <AlertTriangle className="h-3.5 w-3.5 text-crimsonBlocked" />
            <span>Test Gossip Split-View Detection</span>
          </button>
          <button
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-borderSubtle bg-slatePanel text-xs text-steelPlatinum"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {verifyRes && (
        <div
          className={`rounded-xl border p-4 flex flex-wrap items-center justify-between gap-3 ${
            verifyRes.valid
              ? "border-emeraldVerified/40 bg-emeraldVerified/10"
              : "border-crimsonBlocked/40 bg-crimsonBlocked/10"
          }`}
        >
          <div className="flex items-center gap-3">
            {verifyRes.valid ? (
              <CheckCircle2 className="h-5 w-5 text-emeraldVerified" />
            ) : (
              <AlertTriangle className="h-5 w-5 text-crimsonBlocked" />
            )}
            <div className="text-xs">
              <div className="font-semibold text-steelPlatinum">
                Log Verification: {verifyRes.status} (Tree Size: {verifyRes.tree_size} | Checkpoints: {verifyRes.checkpoint_count})
              </div>
              <div className="font-mono text-[11px] text-steelMuted mt-0.5">
                {verifyRes.trust_domain_model.note}
              </div>
            </div>
          </div>
          <StatusBadge label={verifyRes.valid ? "VERIFIED" : verifyRes.status} />
        </div>
      )}

      <MerkleTree3D
        leafCount={leaves.length}
        rootHash={verifyRes?.current_computed_root || ""}
        integrityValid={verifyRes?.valid ?? true}
      />

      {splitDemo && (
        <div className="rounded-xl border border-amberTaint/40 bg-amberTaint/10 p-4 text-xs space-y-2">
          <div className="font-semibold text-steelPlatinum">
            Multi-Witness Gossip Split-View Test Result:
            {Boolean(splitDemo.split_view_detected) ? " SPLIT_VIEW_DETECTED (Attack Caught!)" : " Consistent"}
          </div>
          <pre className="text-[11px] font-mono overflow-x-auto text-steelMuted">
            {JSON.stringify(splitDemo, null, 2)}
          </pre>
        </div>
      )}

      {proofResult && (
        <div className="rounded-xl border border-borderSubtle bg-slatePanel p-4 text-xs space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-steelPlatinum">RFC 6962 Inclusion Proof</span>
            <StatusBadge label={Boolean(proofResult.verified) ? "VERIFIED" : "FAIL"} />
          </div>
          <pre className="text-[11px] font-mono overflow-x-auto text-steelMuted">
            {JSON.stringify(proofResult, null, 2)}
          </pre>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-borderSubtle bg-slatePanel overflow-hidden">
          <div className="px-4 py-3 border-b border-borderSubtle bg-slateElevated/50 text-xs font-semibold text-steelPlatinum">
            Signed Tree Heads &amp; Witness Attestations ({checkpoints.length})
          </div>
          <div className="divide-y divide-borderSubtle max-h-80 overflow-y-auto">
            {checkpoints.map((c) => {
              const wit = witnesses.find((w) => w.checkpoint_id === c.id);
              return (
                <div key={c.id} className="p-3.5 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-steelPlatinum">
                      Tree Size #{c.tree_size} ({c.signing_key_id})
                    </span>
                    <StatusBadge label={wit?.verification_status || "UNWITNESSED"} />
                  </div>
                  <div className="font-mono text-[11px] text-steelMuted break-all">Root: {c.root_hash}</div>
                  {wit && (
                    <div className="text-[11px] text-steelMuted">
                      Witness: {wit.witness_id} ({wit.witness_mode}) | Independent Domain:{" "}
                      <span className="font-mono">{String(wit.trust_domain_independent)}</span>
                    </div>
                  )}
                </div>
              );
            })}
            {checkpoints.length === 0 && (
              <div className="p-6 text-center text-xs text-steelMuted">
                Click &ldquo;Sync Audit &amp; Sign Checkpoint&rdquo; to mint your first Signed Tree Head.
              </div>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-borderSubtle bg-slatePanel overflow-hidden">
          <div className="px-4 py-3 border-b border-borderSubtle bg-slateElevated/50 text-xs font-semibold text-steelPlatinum">
            Merkle Log Leaves (Click to Generate Inclusion Proof)
          </div>
          <div className="divide-y divide-borderSubtle max-h-80 overflow-y-auto">
            {leaves.map((l) => (
              <div key={l.id} className="p-3 text-xs flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-mono font-medium text-steelPlatinum">
                    Leaf #{l.leaf_index} • {l.source_table}
                  </div>
                  <div className="font-mono text-[11px] text-steelMuted truncate">{l.leaf_hash}</div>
                </div>
                <button
                  onClick={() => void handleInclusionProof(l.leaf_index)}
                  className="shrink-0 px-2.5 py-1 rounded border border-borderSubtle bg-slateElevated hover:border-amberGold/50 text-[11px] font-mono text-amberGold"
                >
                  Verify Proof
                </button>
              </div>
            ))}
            {leaves.length === 0 && (
              <div className="p-6 text-center text-xs text-steelMuted">No Merkle leaves indexed yet.</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

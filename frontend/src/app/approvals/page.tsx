"use client";

import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, XCircle, Play, Loader2 } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { ApprovalRequestItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function ApprovalsPage() {
  const { workspace, refresh } = useWorkspace();
  const [items, setItems] = useState<ApprovalRequestItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [lastResolution, setLastResolution] = useState<Record<string, unknown> | null>(null);

  const load = useCallback(async () => {
    if (!workspace) return;
    setLoading(true);
    try {
      setItems(await api.listApprovals(workspace.organization.id));
    } finally {
      setLoading(false);
    }
  }, [workspace]);

  useEffect(() => {
    void load();
  }, [load]);

  async function triggerSampleApprovalHold() {
    if (!workspace) return;
    setBusyId("sample");
    try {
      const orgId = workspace.organization.id;
      await api.createPolicy({
        organization_id: orgId,
        name: "hitl-demo-policy",
        policy_definition: { require_approval_actions: ["write"] },
        activate: true,
      });
      const agents = await api.listAgents(orgId);
      if (agents.length === 0) {
        await api.simulateScenario(orgId, workspace.user.id, "benign_research");
      }
      const list = await api.listAgents(orgId);
      const sup = list.find((a) => a.role_type === "SUPERVISOR") || list[0];
      const exe = list.find((a) => a.role_type === "EXECUTOR") || list[list.length - 1];
      const task = await api.createTask({
        organization_id: orgId,
        owner_user_id: workspace.user.id,
        title: "HITL Held Q4 Summary Write",
        purpose: "Demonstrate human-in-the-loop pause and signed override execution.",
      });
      const del = await api.createDelegation({
        organization_id: orgId,
        task_id: task.id,
        parent_agent_id: sup.id,
        child_agent_id: exe.id,
        allowed_actions: ["read", "write"],
        allowed_resources: ["db://reports/summary/*"],
      });
      await api.executeAction({
        organization_id: orgId,
        task_id: task.id,
        agent_id: exe.id,
        action: "write",
        resource: "db://reports/summary/q4_brief.json",
        request_payload: { status: "PENDING_OPERATOR_SIGNOFF", summary: "Q4 verified by HITL" },
        capability_id: del.capability?.id,
      });
      // Restore default policy cleanly after queuing the sample hold
      await api.createPolicy({
        organization_id: orgId,
        name: "aegismesh-default-policy",
        policy_definition: { require_approval_actions: [] },
        activate: true,
      });
      await load();
      await refresh();
    } finally {
      setBusyId(null);
    }
  }

  async function handleResolve(approvalId: string, decision: "APPROVE" | "REJECT") {
    if (!workspace) return;
    setBusyId(approvalId);
    try {
      const res = await api.resolveApproval(approvalId, {
        organization_id: workspace.organization.id,
        reviewer_user_id: workspace.user.id,
        decision,
        reviewer_note: decision === "APPROVE" ? "Signed operator override via Control Plane" : "Rejected by operator",
      });
      setLastResolution(res);
      await load();
      await refresh();
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">Human-in-the-Loop (HITL) Approval Queue</h1>
          <p className="text-xs text-steelMuted">
            Held REQUIRE_APPROVAL operations waiting for signed HUMAN_APPROVED cryptographic override.
          </p>
        </div>

        <button
          onClick={() => void triggerSampleApprovalHold()}
          disabled={busyId !== null || !workspace}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-amberGold/15 hover:bg-amberGold/25 border border-amberGold/40 text-amberGold text-xs font-medium disabled:opacity-50"
        >
          {busyId === "sample" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
          <span>Trigger Sample HITL Hold</span>
        </button>
      </div>

      {lastResolution && (
        <div className="rounded-lg border border-emeraldVerified/40 bg-slatePanel p-4 space-y-2">
          <div className="text-xs font-semibold text-emeraldVerified">Latest Approval Resolution & Effect Proof</div>
          <pre className="text-[11px] font-mono text-steelPlatinum bg-obsidian p-3 rounded border border-borderSubtle overflow-x-auto">
            {JSON.stringify(lastResolution, null, 2)}
          </pre>
        </div>
      )}

      {loading ? (
        <div className="text-xs font-mono text-steelMuted">Loading approval queue...</div>
      ) : items.length === 0 ? (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-8 text-center text-xs text-steelMuted">
          No approval requests queued yet. Click <span className="text-amberGold font-mono">Trigger Sample HITL Hold</span>{" "}
          to test the end-to-end signed override flow.
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div key={item.id} className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <StatusBadge label={item.status} />
                  <span className="text-xs font-semibold text-steelPlatinum">{item.task_title}</span>
                  <span className="text-xs font-mono text-amberGold">
                    {item.agent_name} → {item.action}({item.resource})
                  </span>
                </div>
                {item.status === "PENDING" && (
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => void handleResolve(item.id, "APPROVE")}
                      disabled={busyId !== null}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emeraldVerified/15 hover:bg-emeraldVerified/25 border border-emeraldVerified/40 text-emeraldVerified text-xs font-medium"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      <span>Approve & Sign Override</span>
                    </button>
                    <button
                      onClick={() => void handleResolve(item.id, "REJECT")}
                      disabled={busyId !== null}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-crimsonBlocked/15 hover:bg-crimsonBlocked/25 border border-crimsonBlocked/40 text-crimsonBlocked text-xs font-medium"
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      <span>Reject & Contain</span>
                    </button>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px] font-mono">
                <div className="rounded border border-borderSubtle bg-obsidian p-2.5">
                  <div className="text-steelMuted mb-1">Request Payload</div>
                  <pre className="text-steelPlatinum overflow-x-auto">{JSON.stringify(item.request_payload, null, 2)}</pre>
                </div>
                <div className="rounded border border-borderSubtle bg-obsidian p-2.5">
                  <div className="text-steelMuted mb-1">Taint & Provenance Context</div>
                  <pre className="text-steelPlatinum overflow-x-auto">{JSON.stringify(item.taint_context, null, 2)}</pre>
                </div>
              </div>

              {item.override_signature && (
                <div className="text-[11px] font-mono text-emeraldVerified truncate">
                  override_signature: {item.override_signature}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

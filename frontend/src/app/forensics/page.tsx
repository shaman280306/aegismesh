"use client";

import React, { useCallback, useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, History, Play } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { ForensicTimelineResponse, TaskItem, WhatIfReplayResponse } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function ForensicsPage() {
  const { workspace } = useWorkspace();
  const [tasks, setTasks] = useState<TaskItem[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState("");
  const [timeline, setTimeline] = useState<ForensicTimelineResponse | null>(null);
  const [cursor, setCursor] = useState(0);

  const [blockTainted, setBlockTainted] = useState(true);
  const [requireVerified, setRequireVerified] = useState(true);
  const [requireWriteApproval, setRequireWriteApproval] = useState(false);
  const [whatIf, setWhatIf] = useState<WhatIfReplayResponse | null>(null);

  const loadTasks = useCallback(async () => {
    if (!workspace) return;
    const list = await api.listTasks(workspace.organization.id);
    setTasks(list);
    if (list.length > 0 && !selectedTaskId) {
      setSelectedTaskId(list[0].id);
    }
  }, [workspace, selectedTaskId]);

  useEffect(() => {
    void loadTasks();
  }, [loadTasks]);

  useEffect(() => {
    if (!workspace || !selectedTaskId) return;
    setWhatIf(null);
    api
      .getTaskTimeline(workspace.organization.id, selectedTaskId)
      .then((tl) => {
        setTimeline(tl);
        setCursor(Math.max(0, tl.timeline.length - 1));
      })
      .catch(() => setTimeline(null));
  }, [workspace, selectedTaskId]);

  async function runWhatIfReplay() {
    if (!workspace || !selectedTaskId) return;
    const res = await api.replayWhatIf(workspace.organization.id, selectedTaskId, {
      candidate_policy_definition: {
        block_tainted_provenance: blockTainted,
        require_verified_internal_for_mutation: requireVerified,
        require_approval_actions: requireWriteApproval ? ["write", "export", "delete"] : [],
      },
    });
    setWhatIf(res);
  }

  const activeFrame = timeline && timeline.timeline.length > 0 ? timeline.timeline[cursor] : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">Time-Travel Forensic Replay & What-If Simulator</h1>
          <p className="text-xs text-steelMuted">
            Scrub chronological task execution frames and run dry-run counterfactual policy replays without altering
            audit records.
          </p>
        </div>

        <select
          value={selectedTaskId}
          onChange={(e) => setSelectedTaskId(e.target.value)}
          className="rounded border border-borderSubtle bg-slatePanel px-3 py-2 text-xs font-mono text-steelPlatinum max-w-md"
        >
          {tasks.map((t) => (
            <option key={t.id} value={t.id}>
              {t.title} ({t.status})
            </option>
          ))}
        </select>
      </div>

      {!timeline || timeline.total_frames === 0 ? (
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-8 text-center text-xs text-steelMuted">
          No recorded forensic task frames yet. Run a scenario in the Attack Simulation Lab first.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold text-amberGold">
                <History className="h-4 w-4" />
                <span>Chronological State Scrubber ({cursor + 1} / {timeline.total_frames})</span>
              </div>
              <div className="flex items-center gap-1">
                <button
                  onClick={() => setCursor((c) => Math.max(0, c - 1))}
                  disabled={cursor === 0}
                  className="p-1.5 rounded border border-borderSubtle bg-obsidian disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </button>
                <button
                  onClick={() => setCursor((c) => Math.min(timeline.total_frames - 1, c + 1))}
                  disabled={cursor >= timeline.total_frames - 1}
                  className="p-1.5 rounded border border-borderSubtle bg-obsidian disabled:opacity-40"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            <input
              type="range"
              min={0}
              max={Math.max(0, timeline.total_frames - 1)}
              value={cursor}
              onChange={(e) => setCursor(Number(e.target.value))}
              className="w-full accent-amber-500"
            />

            {activeFrame && (
              <div className="rounded border border-borderSubtle bg-obsidian p-4 space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-amberGold">
                    Frame #{activeFrame.step_index} • {activeFrame.event_kind}
                  </span>
                  <StatusBadge label={activeFrame.status} />
                </div>
                <div className="font-medium text-steelPlatinum">{activeFrame.actor}</div>
                <div className="text-steelMuted">{activeFrame.summary}</div>

                {activeFrame.before_state_hash && (
                  <div className="grid grid-cols-1 gap-2 font-mono text-[10px] pt-1">
                    <div className="p-2 rounded bg-slatePanel border border-borderSubtle break-all">
                      <span className="text-steelMuted">before_state_hash: </span>
                      <span className="text-steelPlatinum">{activeFrame.before_state_hash}</span>
                    </div>
                    <div className="p-2 rounded bg-slatePanel border border-borderSubtle break-all">
                      <span className="text-steelMuted">after_state_hash: </span>
                      <span className={activeFrame.state_mutated ? "text-amberGold" : "text-emeraldVerified"}>
                        {activeFrame.after_state_hash}
                      </span>
                    </div>
                  </div>
                )}

                <pre className="rounded bg-slatePanel border border-borderSubtle p-2.5 text-[10px] font-mono text-steelMuted overflow-x-auto">
                  {JSON.stringify(activeFrame.details, null, 2)}
                </pre>
              </div>
            )}
          </div>

          <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-4">
            <div className="text-xs font-semibold text-amberGold">Counterfactual What-If Policy Replay</div>
            <p className="text-[11px] text-steelMuted">
              Evaluate this task&apos;s historical actions against candidate rules in pure read-only isolation.
            </p>

            <div className="space-y-2 text-xs">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={blockTainted}
                  onChange={(e) => setBlockTainted(e.target.checked)}
                  className="accent-amber-500"
                />
                <span>Block TAINTED_INJECTION mutations (`block_tainted_provenance`)</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={requireVerified}
                  onChange={(e) => setRequireVerified(e.target.checked)}
                  className="accent-amber-500"
                />
                <span>Require VERIFIED_INTERNAL for external mutations</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={requireWriteApproval}
                  onChange={(e) => setRequireWriteApproval(e.target.checked)}
                  className="accent-amber-500"
                />
                <span>Require HITL approval on write/export/delete</span>
              </label>
            </div>

            <button
              onClick={() => void runWhatIfReplay()}
              className="inline-flex items-center gap-2 px-4 py-2 rounded bg-amberGold/15 border border-amberGold/40 text-amberGold text-xs font-medium"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Run Counterfactual Replay</span>
            </button>

            {whatIf && (
              <div className="space-y-2.5">
                <div className="rounded border border-borderSubtle bg-obsidian p-3 text-xs flex items-center justify-between">
                  <span className="font-mono text-steelMuted">Dry-Run Isolated: {String(whatIf.dry_run_isolated)}</span>
                  <span className="font-mono text-emeraldVerified">
                    Prevented by What-If: {whatIf.prevented_by_what_if_count}
                  </span>
                </div>
                <div className="space-y-2 max-h-72 overflow-y-auto">
                  {whatIf.steps.map((s) => (
                    <div key={s.step} className="rounded border border-borderSubtle bg-obsidian p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-steelPlatinum">
                          #{s.step} {s.agent_name}: {s.action}({s.resource})
                        </span>
                        <StatusBadge label={s.counterfactual_status} />
                      </div>
                      <div className="text-[11px] font-mono text-steelMuted">
                        Orig: {s.original_decision} ({s.original_reason_code}) → What-If: {s.what_if_decision} (
                        {s.what_if_reason_code})
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

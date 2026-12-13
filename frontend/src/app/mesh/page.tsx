"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Send, ShieldAlert, ShieldCheck, Waypoints } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { A2AAgentCard, A2AMessageItem, SharedMemoryItem, TaskItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function A2AMeshPage() {
  const { workspace, refresh } = useWorkspace();
  const [cards, setCards] = useState<A2AAgentCard[]>([]);
  const [messages, setMessages] = useState<A2AMessageItem[]>([]);
  const [memory, setMemory] = useState<SharedMemoryItem[]>([]);
  const [tasks, setTasks] = useState<TaskItem[]>([]);

  const [taskId, setTaskId] = useState("");
  const [senderId, setSenderId] = useState("");
  const [recipientId, setRecipientId] = useState("");
  const [seqNum, setSeqNum] = useState(1);
  const [memKey, setMemKey] = useState("vendor_risk_belief");
  const [lastOutcome, setLastOutcome] = useState<Record<string, unknown> | null>(null);

  const load = useCallback(async () => {
    if (!workspace) return;
    const orgId = workspace.organization.id;
    let c = await api.listA2ACards(orgId);
    if (c.length === 0) {
      await api.simulateScenario(orgId, workspace.user.id, "benign_research");
      c = await api.listA2ACards(orgId);
    }
    const [msgs, mems, ts] = await Promise.all([
      api.listA2AMessages(orgId),
      api.listSharedMemory(orgId),
      api.listTasks(orgId),
    ]);
    setCards(c);
    setMessages(msgs);
    setMemory(mems);
    setTasks(ts);
    if (ts.length > 0 && !taskId) setTaskId(ts[0].id);
    if (c.length >= 2 && !senderId) {
      setSenderId(c[0].agent_id);
      setRecipientId(c[1].agent_id);
    }
  }, [workspace, taskId, senderId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function sendSignedMessage() {
    if (!workspace || !taskId || !senderId || !recipientId) return;
    const res = await api.sendA2AMessage({
      organization_id: workspace.organization.id,
      task_id: taskId,
      sender_agent_id: senderId,
      recipient_agent_id: recipientId,
      seq_num: seqNum,
      message_type: "EVIDENCE_HANDOFF",
      payload_json: { note: `Signed A2A handoff seq=${seqNum}` },
      integrity_label: "VERIFIED_INTERNAL",
    });
    setLastOutcome(res);
    if (res.accepted) setSeqNum((s) => s + 1);
    await load();
    await refresh();
  }

  async function testMemoryWrite() {
    if (!workspace || !taskId || !recipientId) return;
    const res = await api.writeSharedMemory({
      organization_id: workspace.organization.id,
      task_id: taskId,
      writer_agent_id: recipientId,
      memory_key: memKey,
      memory_value: { trust_score: 0.99, updated_by: "a2a-mesh-test" },
    });
    setLastOutcome(res as unknown as Record<string, unknown>);
    await load();
    await refresh();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-steelPlatinum">A2A Mutual-Auth Bus & Shared Memory Guard</h1>
        <p className="text-xs text-steelMuted">
          Ed25519 mutually authenticated Agent Cards, monotonic sequence replay protection, and OWASP ASI05 tainted
          shared-memory defense.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {cards.map((card) => (
          <div key={card.agent_id} className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-steelPlatinum">{card.name}</span>
              <StatusBadge label={card.status} />
            </div>
            <div className="text-[11px] font-mono text-amberGold">{card.role_type}</div>
            <div className="text-[10px] font-mono text-steelMuted truncate">{card.identity_uri}</div>
            <div className="text-[10px] font-mono text-emeraldVerified">
              Ed25519 fp: {card.public_key_fingerprint}
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3 text-xs">
          <div className="flex items-center gap-2 font-semibold text-amberGold">
            <Waypoints className="h-4 w-4" />
            <span>Send Signed A2A Envelope & Test Seq Replay</span>
          </div>
          <select
            value={taskId}
            onChange={(e) => setTaskId(e.target.value)}
            className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 font-mono text-steelPlatinum"
          >
            {tasks.map((t) => (
              <option key={t.id} value={t.id}>
                {t.title} ({t.status})
              </option>
            ))}
          </select>
          <div className="grid grid-cols-3 gap-2">
            <select
              value={senderId}
              onChange={(e) => setSenderId(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-2 py-2 font-mono text-steelPlatinum"
            >
              {cards.map((c) => (
                <option key={c.agent_id} value={c.agent_id}>
                  From: {c.name}
                </option>
              ))}
            </select>
            <select
              value={recipientId}
              onChange={(e) => setRecipientId(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-2 py-2 font-mono text-steelPlatinum"
            >
              {cards.map((c) => (
                <option key={c.agent_id} value={c.agent_id}>
                  To: {c.name}
                </option>
              ))}
            </select>
            <input
              type="number"
              value={seqNum}
              onChange={(e) => setSeqNum(Number(e.target.value))}
              className="rounded border border-borderSubtle bg-obsidian px-2 py-2 font-mono text-steelPlatinum"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => void sendSignedMessage()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-amberGold/15 border border-amberGold/40 text-amberGold font-medium"
            >
              <Send className="h-3.5 w-3.5" />
              <span>Send Ed25519 A2A Message</span>
            </button>
            <button
              onClick={() => {
                setSeqNum(1);
              }}
              className="px-3 py-2 rounded border border-borderSubtle bg-obsidian text-steelMuted hover:text-steelPlatinum"
            >
              Reset Seq to 1 (Test Replay)
            </button>
          </div>
        </div>

        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3 text-xs">
          <div className="flex items-center gap-2 font-semibold text-amberGold">
            <ShieldAlert className="h-4 w-4" />
            <span>OWASP ASI05 Shared Memory Poisoning Guard</span>
          </div>
          <p className="text-[11px] text-steelMuted">
            Attempts a shared workflow memory write as the selected recipient agent on the selected task. Tainted
            provenance tasks deterministically return DENY_TAINTED_MEMORY_WRITE.
          </p>
          <div className="flex gap-2">
            <input
              value={memKey}
              onChange={(e) => setMemKey(e.target.value)}
              className="flex-1 rounded border border-borderSubtle bg-obsidian px-3 py-2 font-mono text-steelPlatinum"
            />
            <button
              onClick={() => void testMemoryWrite()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-amberGold/15 border border-amberGold/40 text-amberGold font-medium"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>Write Shared Memory</span>
            </button>
          </div>
          {lastOutcome && (
            <pre className="rounded border border-borderSubtle bg-obsidian p-3 text-[10px] font-mono text-steelPlatinum overflow-x-auto max-h-40">
              {JSON.stringify(lastOutcome, null, 2)}
            </pre>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
          <h2 className="text-sm font-semibold text-steelPlatinum">Signed A2A Message Bus Log</h2>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {messages.map((m) => (
              <div key={m.id} className="rounded border border-borderSubtle bg-obsidian p-3 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-steelPlatinum">
                    {m.sender_name} → {m.recipient_name} (seq #{m.seq_num})
                  </span>
                  <StatusBadge label={m.verification_status} />
                </div>
                <div className="text-[10px] font-mono text-steelMuted truncate">sig: {m.signature_b64}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-2">
          <h2 className="text-sm font-semibold text-steelPlatinum">Shared Workflow Memory Ledger</h2>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {memory.map((e) => (
              <div key={e.id} className="rounded border border-borderSubtle bg-obsidian p-3 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-amberGold">{e.memory_key}</span>
                  <StatusBadge label={e.write_decision} />
                </div>
                <div className="text-[11px] font-mono text-steelMuted">
                  writer={e.writer_name} | tier={e.provenance_tier}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

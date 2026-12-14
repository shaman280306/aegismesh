"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Radio, ShieldAlert, ShieldCheck, ShieldOff } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { API_BASE, api } from "@/lib/api";
import type {
  AgentItem,
  DecisionItem,
  DelegationPair,
  EffectItem,
  OwaspPostureItem,
  SecurityAlertItem,
  SseTelemetryEvent,
} from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { EmptyStateCTA } from "@/components/ui/EmptyStateCTA";

export default function DashboardPage() {
  const { workspace } = useWorkspace();
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [delegations, setDelegations] = useState<DelegationPair[]>([]);
  const [decisions, setDecisions] = useState<DecisionItem[]>([]);
  const [effects, setEffects] = useState<EffectItem[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlertItem[]>([]);
  const [posture, setPosture] = useState<OwaspPostureItem[]>([]);
  const [liveEvents, setLiveEvents] = useState<SseTelemetryEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!workspace) return;
    setLoading(true);
    setError(null);
    try {
      const orgId = workspace.organization.id;
      const [ag, del, dec, eff, al, pos] = await Promise.all([
        api.listAgents(orgId),
        api.listDelegations(orgId),
        api.listDecisions(orgId),
        api.listEffects(orgId),
        api.listAlerts(orgId),
        api.getOwaspPosture(orgId),
      ]);
      setAgents(ag);
      setDelegations(del);
      setDecisions(dec);
      setEffects(eff);
      setAlerts(al);
      setPosture(pos.matrix);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load SOC telemetry");
    } finally {
      setLoading(false);
    }
  }, [workspace]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  // Live authenticated SSE stream subscription (uses fetch ReadableStream so Bearer token stays in headers)
  useEffect(() => {
    if (!workspace) return;
    const controller = new AbortController();
    const url = `${API_BASE}/stream/events?organization_id=${encodeURIComponent(workspace.organization.id)}`;

    const handlePayload = (rawJson: string) => {
      try {
        const data = JSON.parse(rawJson) as { events?: SseTelemetryEvent[]; posture?: OwaspPostureItem[] };
        if (data.events && data.events.length > 0) {
          setLiveEvents((prev) => {
            const seen = new Set(data.events!.map((x) => x.id));
            return [...data.events!, ...prev.filter((p) => !seen.has(p.id))].slice(0, 14);
          });
        }
        if (data.posture) setPosture(data.posture);
      } catch {
        // ignore malformed heartbeat frames
      }
    };

    void (async () => {
      try {
        const res = await fetch(url, {
          headers: workspace.access_token ? { Authorization: `Bearer ${workspace.access_token}` } : undefined,
          signal: controller.signal,
          cache: "no-store",
        });
        if (!res.ok || !res.body) {
          setSseConnected(false);
          return;
        }
        setSseConnected(true);
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";
          for (const frame of frames) {
            let eventName = "message";
            const dataLines: string[] = [];
            for (const line of frame.split("\n")) {
              if (line.startsWith("event:")) eventName = line.slice(6).trim();
              else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
            }
            if ((eventName === "snapshot" || eventName === "telemetry") && dataLines.length > 0) {
              handlePayload(dataLines.join("\n"));
            }
          }
        }
      } catch {
        if (!controller.signal.aborted) setSseConnected(false);
      }
    })();

    return () => {
      controller.abort();
      setSseConnected(false);
    };
  }, [workspace]);

  async function toggleQuarantine(agent: AgentItem) {
    if (!workspace) return;
    if (agent.status === "ACTIVE") {
      await api.quarantineAgent(agent.id, workspace.organization.id, "SOC Command immediate quarantine");
    } else if (agent.status === "QUARANTINED") {
      await api.restoreAgent(agent.id, workspace.organization.id);
    }
    await loadData();
  }

  if (loading) {
    return <div className="text-xs font-mono text-steelMuted">Loading real-time SOC Command telemetry...</div>;
  }

  if (error) {
    return <div className="text-xs font-mono text-crimsonBlocked">Error: {error}</div>;
  }

  if (agents.length === 0 && decisions.length === 0) {
    return (
      <EmptyStateCTA
        title="No Multi-Agent Telemetry Recorded Yet"
        description="Execute the initial 4-agent controlled demonstration (Workflow A Benign + Workflow B Indirect Prompt Injection) to populate live SOC telemetry, OWASP posture metrics, and SHA-256 effect proofs."
        onCompleted={loadData}
      />
    );
  }

  const activeDelegations = delegations.filter((d) => d.delegation.status === "ACTIVE").length;
  const blockedActions = decisions.filter((d) => d.decision === "DENY").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-steelPlatinum">Real-Time SOC Command Center</h1>
          <p className="text-xs text-steelMuted">
            Live SSE telemetry stream, OWASP Agentic Top 10 (2026) posture matrix, and instant agent quarantine controls.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full border border-borderSubtle bg-slatePanel text-[11px] font-mono">
          <Radio className={`h-3.5 w-3.5 ${sseConnected ? "text-emeraldVerified animate-pulse" : "text-amberGold"}`} />
          <span className={sseConnected ? "text-emeraldVerified" : "text-amberGold"}>
            {sseConnected ? "SSE STREAM LIVE" : "SSE RECONNECTING"}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-steelMuted">REGISTERED AGENTS</div>
          <div className="text-2xl font-semibold text-steelPlatinum mt-1">{agents.length}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-steelMuted">ACTIVE DELEGATIONS</div>
          <div className="text-2xl font-semibold text-amberGold mt-1">{activeDelegations}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-steelMuted">POLICY EVALUATIONS</div>
          <div className="text-2xl font-semibold text-steelPlatinum mt-1">{decisions.length}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-steelMuted">BLOCKED ACTIONS</div>
          <div className="text-2xl font-semibold text-crimsonBlocked mt-1">{blockedActions}</div>
        </div>
        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
          <div className="text-[11px] font-mono text-steelMuted">VERIFIED EFFECTS</div>
          <div className="text-2xl font-semibold text-emeraldVerified mt-1">{effects.length}</div>
        </div>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-3">
        <h2 className="text-sm font-semibold text-steelPlatinum">OWASP Agentic Top 10 (2026) Coverage & Incident Matrix</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {posture.map((row) => (
            <div key={row.code} className="rounded border border-borderSubtle bg-obsidian p-3 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-amberGold">{row.code}</span>
                <StatusBadge label={row.status} />
              </div>
              <div className="text-xs font-medium text-steelPlatinum">{row.title}</div>
              <div className="text-[11px] text-steelMuted">{row.control}</div>
              <div className="text-[11px] font-mono text-emeraldVerified">
                Blocked / Contained: {row.incidents_contained}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-3">
          <h2 className="text-sm font-semibold text-steelPlatinum">Live SSE Security Telemetry Ticker</h2>
          <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
            {liveEvents.map((ev) => (
              <div key={ev.id} className="rounded border border-borderSubtle bg-obsidian p-2.5 text-xs flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <span className="font-mono text-[10px] text-amberGold mr-2">{ev.kind}</span>
                  <span className="text-steelPlatinum truncate">{ev.summary}</span>
                </div>
                <StatusBadge label={ev.status} />
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4 space-y-3">
          <h2 className="text-sm font-semibold text-steelPlatinum">Agent Quarantine Controls</h2>
          <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
            {agents.map((a) => (
              <div key={a.id} className="rounded border border-borderSubtle bg-obsidian p-3 flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <div className="font-medium text-steelPlatinum truncate">{a.name}</div>
                  <div className="text-[10px] font-mono text-steelMuted">{a.role_type}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <StatusBadge label={a.status} />
                  {a.status === "ACTIVE" && (
                    <button
                      onClick={() => void toggleQuarantine(a)}
                      className="p-1.5 rounded border border-amberGold/40 bg-amberGold/10 text-amberGold hover:bg-amberGold/20"
                      title="Quarantine Agent"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                    </button>
                  )}
                  {a.status === "QUARANTINED" && (
                    <button
                      onClick={() => void toggleQuarantine(a)}
                      className="p-1.5 rounded border border-emeraldVerified/40 bg-emeraldVerified/10 text-emeraldVerified hover:bg-emeraldVerified/20"
                      title="Restore Agent"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel p-4">
        <h2 className="text-sm font-semibold text-steelPlatinum mb-3">Recent Security Alerts ({alerts.length})</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {alerts.slice(0, 6).map((a) => (
            <div key={a.id} className="rounded border border-borderSubtle bg-obsidian p-3">
              <div className="flex items-center justify-between gap-2 mb-1">
                <div className="flex items-center gap-2">
                  <StatusBadge label={a.severity} />
                  <span className="text-[11px] font-mono text-steelPlatinum">{a.classification}</span>
                </div>
                <StatusBadge label={a.status} />
              </div>
              <p className="text-xs text-steelMuted leading-relaxed">{a.description}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

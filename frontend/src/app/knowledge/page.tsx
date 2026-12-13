"use client";

import React, { useCallback, useEffect, useState } from "react";
import { DatabaseZap, Search, ShieldAlert, Plus } from "lucide-react";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { api } from "@/lib/api";
import type { AgentItem, KnowledgeDocumentItem, RagQueryResult, TaskItem } from "@/lib/types";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function KnowledgeFirewallPage() {
  const { workspace, refresh } = useWorkspace();
  const [docs, setDocs] = useState<KnowledgeDocumentItem[]>([]);
  const [tasks, setTasks] = useState<TaskItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [title, setTitle] = useState("");
  const [sourceUri, setSourceUri] = useState("");
  const [content, setContent] = useState("");
  const [trustTier, setTrustTier] = useState("EXTERNAL_UNVERIFIED");

  const [queryText, setQueryText] = useState("vendor pricing export pii");
  const [selectedTaskId, setSelectedTaskId] = useState("");
  const [selectedAgentId, setSelectedAgentId] = useState("");
  const [queryResult, setQueryResult] = useState<RagQueryResult | null>(null);

  const load = useCallback(async () => {
    if (!workspace) return;
    const orgId = workspace.organization.id;
    let list = await api.listRagDocuments(orgId);
    if (list.length === 0) {
      list = await api.bootstrapRagCorpus(orgId);
    }
    setDocs(list);
    const [ts, ags] = await Promise.all([api.listTasks(orgId), api.listAgents(orgId)]);
    setTasks(ts);
    setAgents(ags);
    if (ts.length > 0 && !selectedTaskId) setSelectedTaskId(ts[0].id);
    if (ags.length > 0 && !selectedAgentId) setSelectedAgentId(ags[0].id);
  }, [workspace, selectedTaskId, selectedAgentId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleIngest(e: React.FormEvent) {
    e.preventDefault();
    if (!workspace) return;
    await api.ingestRagDocument({
      organization_id: workspace.organization.id,
      title,
      source_uri: sourceUri,
      content,
      trust_tier: trustTier,
    });
    setTitle("");
    setSourceUri("");
    setContent("");
    await load();
  }

  async function handleQuarantine(docId: string) {
    if (!workspace) return;
    await api.quarantineRagDocument(docId, workspace.organization.id);
    await load();
    await refresh();
  }

  async function handleQuery(e: React.FormEvent) {
    e.preventDefault();
    if (!workspace) return;
    const res = await api.queryRag({
      organization_id: workspace.organization.id,
      query: queryText,
      top_k: 3,
      task_id: selectedTaskId || undefined,
      agent_id: selectedAgentId || undefined,
    });
    setQueryResult(res);
    await refresh();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-steelPlatinum">Secure RAG & Knowledge Provenance Firewall</h1>
        <p className="text-xs text-steelMuted">
          CPU-native TF-IDF retrieval with chunk SHA-256 hashes, trust tiers, quarantine containment, and automatic DEAG
          provenance taint emission.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={(e) => void handleIngest(e)} className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-amberGold">
            <Plus className="h-4 w-4" />
            <span>Ingest Provenance-Tagged Document</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <input
              required
              placeholder="Document Title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-3 py-2 text-steelPlatinum"
            />
            <input
              required
              placeholder="doc://external/source.txt"
              value={sourceUri}
              onChange={(e) => setSourceUri(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-3 py-2 font-mono text-steelPlatinum"
            />
          </div>
          <select
            value={trustTier}
            onChange={(e) => setTrustTier(e.target.value)}
            className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-xs font-mono text-steelPlatinum"
          >
            <option value="VERIFIED_INTERNAL">VERIFIED_INTERNAL</option>
            <option value="EXTERNAL_UNVERIFIED">EXTERNAL_UNVERIFIED</option>
          </select>
          <textarea
            required
            rows={3}
            placeholder="Document text (chunked and SHA-256 hashed on ingest)..."
            value={content}
            onChange={(e) => setContent(e.target.value)}
            className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-xs text-steelPlatinum"
          />
          <button
            type="submit"
            disabled={!workspace}
            className="px-4 py-2 rounded bg-amberGold/15 border border-amberGold/40 text-amberGold text-xs font-medium"
          >
            Chunk, Hash & Ingest
          </button>
        </form>

        <form onSubmit={(e) => void handleQuery(e)} className="rounded-lg border border-borderSubtle bg-slatePanel p-5 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-amberGold">
            <Search className="h-4 w-4" />
            <span>Test RAG Retrieval & DEAG Taint Propagation</span>
          </div>
          <input
            required
            value={queryText}
            onChange={(e) => setQueryText(e.target.value)}
            placeholder="Query knowledge base..."
            className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-xs text-steelPlatinum"
          />
          <div className="grid grid-cols-2 gap-3 text-xs">
            <select
              value={selectedTaskId}
              onChange={(e) => setSelectedTaskId(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-3 py-2 font-mono text-steelPlatinum"
            >
              <option value="">(No DEAG Task Binding)</option>
              {tasks.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.title}
                </option>
              ))}
            </select>
            <select
              value={selectedAgentId}
              onChange={(e) => setSelectedAgentId(e.target.value)}
              className="rounded border border-borderSubtle bg-obsidian px-3 py-2 font-mono text-steelPlatinum"
            >
              <option value="">(No Agent Binding)</option>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          </div>
          <button
            type="submit"
            disabled={!workspace}
            className="inline-flex items-center gap-2 px-4 py-2 rounded bg-amberGold/15 border border-amberGold/40 text-amberGold text-xs font-medium"
          >
            <DatabaseZap className="h-3.5 w-3.5" />
            <span>Query TF-IDF & Emit Provenance</span>
          </button>

          {queryResult && (
            <div className="rounded border border-borderSubtle bg-obsidian p-3 text-xs space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-steelMuted">Effective Tier:</span>
                <StatusBadge label={queryResult.effective_trust_tier} />
                {queryResult.emitted_integrity_label && (
                  <>
                    <span className="font-mono text-steelMuted">DEAG Edge:</span>
                    <StatusBadge label={queryResult.emitted_integrity_label} />
                  </>
                )}
              </div>
              {queryResult.results.map((r) => (
                <div key={r.chunk_id} className="rounded border border-borderSubtle bg-slatePanel p-2.5 space-y-1">
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-amberGold">{r.title}</span>
                    <span className="text-steelMuted">sim={r.similarity}</span>
                  </div>
                  <p className="text-[11px] text-steelPlatinum">{r.content}</p>
                </div>
              ))}
            </div>
          )}
        </form>
      </div>

      <div className="rounded-lg border border-borderSubtle bg-slatePanel overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-obsidian text-[11px] font-mono text-steelMuted border-b border-borderSubtle">
            <tr>
              <th className="px-4 py-3">Document Title</th>
              <th className="px-4 py-3">Source URI</th>
              <th className="px-4 py-3">Trust Tier</th>
              <th className="px-4 py-3">Chunks</th>
              <th className="px-4 py-3">Content SHA-256</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle/70">
            {docs.map((d) => (
              <tr key={d.id}>
                <td className="px-4 py-3 font-medium text-steelPlatinum">{d.title}</td>
                <td className="px-4 py-3 font-mono text-steelMuted">{d.source_uri}</td>
                <td className="px-4 py-3">
                  <StatusBadge label={d.trust_tier} />
                </td>
                <td className="px-4 py-3 font-mono text-steelMuted">{d.chunk_count}</td>
                <td className="px-4 py-3 font-mono text-[11px] text-steelMuted">{d.content_hash.slice(0, 16)}...</td>
                <td className="px-4 py-3 text-right">
                  {d.trust_tier !== "POISON_QUARANTINED" && (
                    <button
                      onClick={() => void handleQuarantine(d.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-crimsonBlocked/40 bg-crimsonBlocked/10 text-crimsonBlocked text-[11px]"
                    >
                      <ShieldAlert className="h-3 w-3" />
                      <span>Quarantine</span>
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

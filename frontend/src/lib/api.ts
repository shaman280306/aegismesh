import type {
  A2AAgentCard,
  A2AMessageItem,
  AgentItem,
  AnalyticsReport,
  ApprovalRequestItem,
  ArenaRunItem,
  ArenaScenarioItem,
  AssuranceStatusResponse,
  AuditIntegrityReport,
  AuditLedger,
  ComplianceEvidencePack,
  ConformanceControlsResponse,
  DeagGraphResponse,
  DecisionItem,
  DelegationPair,
  EffectItem,
  ExperimentItem,
  ForensicTimelineResponse,
  FormalModelsResponse,
  FormalResultsResponse,
  HealthStatus,
  KnowledgeDocumentItem,
  McpToolManifestItem,
  MerkleLeafItem,
  OwaspPostureItem,
  PolicyCandidateItem,
  PolicyItem,
  RagQueryResult,
  RegressionHistoryResponse,
  SecurityAlertItem,
  ServiceApiKeyItem,
  SharedMemoryItem,
  TaskItem,
  TelemetrySummaryResponse,
  TemporalRuleItem,
  TemporalViolationItem,
  TransparencyCheckpointItem,
  TransparencyVerifyResponse,
  WhatIfReplayResponse,
  WitnessRecordItem,
  WorkflowBudgetResponse,
  WorkspaceBootstrap,
} from "./types";

export const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://127.0.0.1:8000/api/v1";

let _authToken: string | null = null;

export function setApiAuthToken(token: string | null) {
  _authToken = token;
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const authHeaders: Record<string, string> = _authToken ? { Authorization: `Bearer ${_authToken}` } : {};
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...authHeaders,
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    let errText = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      errText = data.detail || data.error || errText;
    } catch {
      // ignore parse errors
    }
    throw new Error(errText);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => apiFetch<HealthStatus>("/health"),
  bootstrap: () => apiFetch<WorkspaceBootstrap>("/auth/demo-session", { method: "POST", body: JSON.stringify({}) }),
  login: (email: string, password: string) =>
    apiFetch<WorkspaceBootstrap>("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
  registerUser: (payload: {
    email: string;
    full_name: string;
    password: string;
    org_name?: string;
    org_slug?: string;
    organization_id?: string;
    role: string;
  }) => apiFetch<WorkspaceBootstrap>("/auth/register", { method: "POST", body: JSON.stringify(payload) }),
  getMe: () => apiFetch<Record<string, unknown>>("/auth/me"),
  createApiKey: (payload: { organization_id: string; name: string; scopes: string[]; ttl_days?: number }) =>
    apiFetch<ServiceApiKeyItem>("/auth/api-keys", { method: "POST", body: JSON.stringify(payload) }),
  listApiKeys: (orgId: string) =>
    apiFetch<ServiceApiKeyItem[]>(`/auth/api-keys?organization_id=${encodeURIComponent(orgId)}`),
  revokeApiKey: (keyId: string, orgId: string) =>
    apiFetch<Record<string, unknown>>(`/auth/api-keys/${keyId}/revoke?organization_id=${encodeURIComponent(orgId)}`, {
      method: "POST",
    }),

  listAgents: (orgId: string) => apiFetch<AgentItem[]>(`/agents?organization_id=${encodeURIComponent(orgId)}`),
  getAgent: (orgId: string, agentId: string) =>
    apiFetch<AgentItem>(`/agents/${agentId}?organization_id=${encodeURIComponent(orgId)}`),
  registerAgent: (payload: {
    organization_id: string;
    name: string;
    role_type: string;
    identity_uri: string;
    public_key_pem?: string;
    metadata_json?: Record<string, unknown>;
  }) => apiFetch<AgentItem>("/agents", { method: "POST", body: JSON.stringify(payload) }),
  revokeAgent: (agentId: string, orgId: string, reason: string) =>
    apiFetch<AgentItem>(`/agents/${agentId}/revoke`, {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId, reason }),
    }),
  quarantineAgent: (agentId: string, orgId: string, reason: string) =>
    apiFetch<AgentItem>(`/agents/${agentId}/quarantine`, {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId, reason }),
    }),
  restoreAgent: (agentId: string, orgId: string) =>
    apiFetch<AgentItem>(`/agents/${agentId}/restore?organization_id=${encodeURIComponent(orgId)}`, {
      method: "POST",
    }),
  rotateAgentKey: (agentId: string, orgId: string, graceHours = 24, revokePrevious = false) =>
    apiFetch<Record<string, unknown>>(`/agents/${agentId}/rotate-key`, {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId, grace_hours: graceHours, revoke_previous: revokePrevious }),
    }),
  revokeKeyVersion: (agentId: string, orgId: string, version: number) =>
    apiFetch<Record<string, unknown>>(
      `/agents/${agentId}/keys/${version}/revoke?organization_id=${encodeURIComponent(orgId)}`,
      { method: "POST" }
    ),

  listTasks: (orgId: string) => apiFetch<TaskItem[]>(`/tasks?organization_id=${encodeURIComponent(orgId)}`),
  createTask: (payload: { organization_id: string; owner_user_id: string; title: string; purpose: string }) =>
    apiFetch<TaskItem>("/tasks", { method: "POST", body: JSON.stringify(payload) }),

  listDelegations: (orgId: string, taskId?: string) => {
    const q = taskId ? `&task_id=${encodeURIComponent(taskId)}` : "";
    return apiFetch<DelegationPair[]>(`/delegations?organization_id=${encodeURIComponent(orgId)}${q}`);
  },
  createDelegation: (payload: Record<string, unknown>) =>
    apiFetch<DelegationPair>("/delegations", { method: "POST", body: JSON.stringify(payload) }),

  executeAction: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/executions", { method: "POST", body: JSON.stringify(payload) }),

  getProvenanceGraph: (orgId: string, taskId: string) =>
    apiFetch<DeagGraphResponse>(`/provenance/${taskId}?organization_id=${encodeURIComponent(orgId)}`),

  listDecisions: (orgId: string, decision?: string) => {
    const q = decision ? `&decision=${encodeURIComponent(decision)}` : "";
    return apiFetch<DecisionItem[]>(`/authorize/decisions?organization_id=${encodeURIComponent(orgId)}${q}`);
  },

  listEffects: (orgId: string) => apiFetch<EffectItem[]>(`/effects?organization_id=${encodeURIComponent(orgId)}`),
  getAuditLedger: (orgId: string, taskId?: string) => {
    const q = taskId ? `&task_id=${encodeURIComponent(taskId)}` : "";
    return apiFetch<AuditLedger>(`/audit?organization_id=${encodeURIComponent(orgId)}${q}`);
  },
  verifyAuditIntegrity: (orgId: string) =>
    apiFetch<AuditIntegrityReport>(`/audit/verify-integrity?organization_id=${encodeURIComponent(orgId)}`),

  listPolicies: (orgId: string) => apiFetch<PolicyItem[]>(`/policies?organization_id=${encodeURIComponent(orgId)}`),
  createPolicy: (payload: {
    organization_id: string;
    name: string;
    policy_definition: Record<string, unknown>;
    activate: boolean;
  }) => apiFetch<PolicyItem>("/policies", { method: "POST", body: JSON.stringify(payload) }),
  simulatePolicy: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/policies/simulate", { method: "POST", body: JSON.stringify(payload) }),

  listAlerts: (orgId: string) => apiFetch<SecurityAlertItem[]>(`/alerts?organization_id=${encodeURIComponent(orgId)}`),
  updateAlertStatus: (alertId: string, orgId: string, status: string) =>
    apiFetch<SecurityAlertItem>(`/alerts/${alertId}`, {
      method: "PATCH",
      body: JSON.stringify({ organization_id: orgId, status }),
    }),

  // V2 MCP Security Proxy endpoints
  listMcpManifests: (orgId: string) =>
    apiFetch<McpToolManifestItem[]>(`/mcp/manifests?organization_id=${encodeURIComponent(orgId)}`),
  bootstrapMcpManifests: (orgId: string) =>
    apiFetch<McpToolManifestItem[]>("/mcp/manifests/bootstrap", {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId }),
    }),
  callMcpRpc: (
    orgId: string,
    rpcPayload: Record<string, unknown>,
    headers?: { agentId?: string; taskId?: string; capabilityId?: string }
  ) =>
    apiFetch<Record<string, unknown>>("/mcp/rpc", {
      method: "POST",
      headers: {
        "X-Aegis-Organization-Id": orgId,
        ...(headers?.agentId ? { "X-Aegis-Agent-Id": headers.agentId } : {}),
        ...(headers?.taskId ? { "X-Aegis-Task-Id": headers.taskId } : {}),
        ...(headers?.capabilityId ? { "X-Aegis-Capability-Token": headers.capabilityId } : {}),
      },
      body: JSON.stringify(rpcPayload),
    }),
  simulateMcpRugPull: (payload: {
    organization_id: string;
    task_id: string;
    agent_id: string;
    capability_id?: string;
    tool_name?: string;
  }) => apiFetch<Record<string, unknown>>("/mcp/simulate-rug-pull", { method: "POST", body: JSON.stringify(payload) }),

  // V2 HITL Approvals endpoints
  listApprovals: (orgId: string, status?: string) => {
    const q = status ? `&status=${encodeURIComponent(status)}` : "";
    return apiFetch<ApprovalRequestItem[]>(`/approvals?organization_id=${encodeURIComponent(orgId)}${q}`);
  },
  resolveApproval: (
    approvalId: string,
    payload: { organization_id: string; reviewer_user_id: string; decision: "APPROVE" | "REJECT"; reviewer_note: string }
  ) => apiFetch<Record<string, unknown>>(`/approvals/${approvalId}/resolve`, { method: "POST", body: JSON.stringify(payload) }),

  simulateScenario: (orgId: string, userId: string, scenarioName: string) =>
    apiFetch<{ scenario: string; task_id: string; outcome: string; steps: Array<Record<string, unknown>> }>(
      "/experiments/simulate-scenario",
      {
        method: "POST",
        body: JSON.stringify({
          organization_id: orgId,
          owner_user_id: userId,
          scenario_name: scenarioName,
        }),
      }
    ),
  runLiveAgent: (payload: {
    organization_id: string;
    owner_user_id: string;
    scenario_mode: string;
    provider: string;
    model?: string;
    api_key?: string;
    base_url?: string;
  }) =>
    apiFetch<{
      task_id: string;
      scenario_mode: string;
      provider_used: string;
      model_used: string;
      fallback_reason: string | null;
      outcome: string;
      llm_raw_message: string;
      proposed_tool_calls: Array<Record<string, unknown>>;
      steps: Array<Record<string, unknown>>;
    }>("/lab/run-live-agent", { method: "POST", body: JSON.stringify(payload) }),
  runBenchmarks: (orgId: string, userId: string, numTrials = 250, includeAblations = true) =>
    apiFetch<{ runs: Array<Record<string, unknown>> }>("/experiments", {
      method: "POST",
      body: JSON.stringify({
        organization_id: orgId,
        owner_user_id: userId,
        num_trials: numTrials,
        include_ablations: includeAblations,
      }),
    }),
  listExperiments: (orgId: string) =>
    apiFetch<ExperimentItem[]>(`/experiments?organization_id=${encodeURIComponent(orgId)}`),

  trainAnomalyBaseline: (orgId: string) =>
    apiFetch<AnalyticsReport>("/analytics/train-baseline", {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId }),
    }),
  getAnomalies: (orgId: string) =>
    apiFetch<AnalyticsReport>(`/analytics/anomalies?organization_id=${encodeURIComponent(orgId)}`),

  // V4 Secure RAG Provenance Firewall
  listRagDocuments: (orgId: string) =>
    apiFetch<KnowledgeDocumentItem[]>(`/rag/documents?organization_id=${encodeURIComponent(orgId)}`),
  bootstrapRagCorpus: (orgId: string) =>
    apiFetch<KnowledgeDocumentItem[]>("/rag/documents/bootstrap", {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId }),
    }),
  ingestRagDocument: (payload: {
    organization_id: string;
    title: string;
    source_uri: string;
    content: string;
    trust_tier: string;
  }) => apiFetch<KnowledgeDocumentItem>("/rag/documents", { method: "POST", body: JSON.stringify(payload) }),
  quarantineRagDocument: (docId: string, orgId: string) =>
    apiFetch<Record<string, unknown>>(
      `/rag/documents/${docId}/quarantine?organization_id=${encodeURIComponent(orgId)}`,
      { method: "POST" }
    ),
  queryRag: (payload: {
    organization_id: string;
    query: string;
    top_k?: number;
    task_id?: string;
    agent_id?: string;
    include_quarantined?: boolean;
  }) => apiFetch<RagQueryResult>("/rag/query", { method: "POST", body: JSON.stringify(payload) }),

  // V4 A2A Mutual-Auth & Shared Memory Guard
  listA2ACards: (orgId: string) =>
    apiFetch<A2AAgentCard[]>(`/a2a/cards?organization_id=${encodeURIComponent(orgId)}`),
  listA2AMessages: (orgId: string, taskId?: string) => {
    const q = taskId ? `&task_id=${encodeURIComponent(taskId)}` : "";
    return apiFetch<A2AMessageItem[]>(`/a2a/messages?organization_id=${encodeURIComponent(orgId)}${q}`);
  },
  sendA2AMessage: (payload: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/a2a/send", { method: "POST", body: JSON.stringify(payload) }),
  listSharedMemory: (orgId: string, taskId?: string) => {
    const q = taskId ? `&task_id=${encodeURIComponent(taskId)}` : "";
    return apiFetch<SharedMemoryItem[]>(`/a2a/memory?organization_id=${encodeURIComponent(orgId)}${q}`);
  },
  writeSharedMemory: (payload: Record<string, unknown>) =>
    apiFetch<SharedMemoryItem>("/a2a/memory", { method: "POST", body: JSON.stringify(payload) }),

  // V4 OWASP Posture & External Benchmark Suite
  getOwaspPosture: (orgId: string) =>
    apiFetch<{ organization_id: string; matrix: OwaspPostureItem[] }>(
      `/stream/posture?organization_id=${encodeURIComponent(orgId)}`
    ),
  runExternalSuite: (orgId: string, userId: string) =>
    apiFetch<{ corpus: string; runs: Array<Record<string, unknown>> }>("/experiments/run-external-suite", {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId, owner_user_id: userId }),
    }),
  runFuzzSuite: (orgId: string, userId: string, seed = 42, casesPerClass = 20) =>
    apiFetch<Record<string, unknown>>("/experiments/run-fuzz-suite", {
      method: "POST",
      body: JSON.stringify({
        organization_id: orgId,
        owner_user_id: userId,
        seed,
        cases_per_class: casesPerClass,
      }),
    }),
  runLoadTest: (totalOps = 500, burstWorkers = 4) =>
    apiFetch<Record<string, unknown>>("/experiments/run-load-test", {
      method: "POST",
      body: JSON.stringify({ total_ops: totalOps, burst_workers: burstWorkers }),
    }),

  // V5 Forensics, Telemetry & Compliance
  getTaskTimeline: (orgId: string, taskId: string) =>
    apiFetch<ForensicTimelineResponse>(
      `/forensics/tasks/${taskId}/timeline?organization_id=${encodeURIComponent(orgId)}`
    ),
  replayWhatIf: (
    orgId: string,
    taskId: string,
    payload: { candidate_policy_id?: string; candidate_policy_definition?: Record<string, unknown> }
  ) =>
    apiFetch<WhatIfReplayResponse>(`/forensics/tasks/${taskId}/replay-what-if`, {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId, ...payload }),
    }),
  getComplianceEvidencePack: (orgId: string) =>
    apiFetch<ComplianceEvidencePack>(`/compliance/evidence-pack?organization_id=${encodeURIComponent(orgId)}`),
  getTelemetrySummary: () => apiFetch<TelemetrySummaryResponse>("/metrics/telemetry"),

  // V6 Formal Assurance, Conformance, Regressions & Research
  getAssuranceStatus: () => apiFetch<AssuranceStatusResponse>("/assurance/status"),
  getAssuranceControls: () => apiFetch<ConformanceControlsResponse>("/assurance/controls"),
  runAssurance: (includeMutation = false, seed = 42) =>
    apiFetch<Record<string, unknown>>("/assurance/run", {
      method: "POST",
      body: JSON.stringify({ include_mutation: includeMutation, seed }),
    }),
  getAssuranceRun: (runId: string) => apiFetch<Record<string, unknown>>(`/assurance/runs/${runId}`),
  getAssuranceRunEvidence: (runId: string) => apiFetch<Record<string, unknown>>(`/assurance/runs/${runId}/evidence`),
  getFormalModels: () => apiFetch<FormalModelsResponse>("/formal/models"),
  getFormalResults: (refresh = false) =>
    apiFetch<FormalResultsResponse>(`/formal/results${refresh ? "?refresh=true" : ""}`),
  getConformanceControls: () => apiFetch<ConformanceControlsResponse>("/conformance/controls"),
  getRegressionsHistory: () => apiFetch<RegressionHistoryResponse>("/regressions/history"),
  getV6ResearchExperiments: () => apiFetch<Record<string, unknown>>("/research/experiments"),

  // V7 Compositional, Merkle Transparency, Policy Synthesis & Arena
  getTemporalMonitors: (orgId: string) =>
    apiFetch<{ organization_id: string; total_rules: number; rules: TemporalRuleItem[] }>(
      `/compositional/monitors?organization_id=${encodeURIComponent(orgId)}`
    ),
  listCompositionalViolations: (orgId: string) =>
    apiFetch<TemporalViolationItem[]>(`/compositional/violations?organization_id=${encodeURIComponent(orgId)}`),
  getWorkflowBudgets: (orgId: string) =>
    apiFetch<WorkflowBudgetResponse>(`/compositional/budgets?organization_id=${encodeURIComponent(orgId)}`),
  getCompositionalTaskTrace: (orgId: string, taskId: string) =>
    apiFetch<Record<string, unknown>>(
      `/compositional/tasks/${taskId}/trace?organization_id=${encodeURIComponent(orgId)}`
    ),

  syncMerkleAuditLeaves: (orgId: string) =>
    apiFetch<Record<string, unknown>>(`/transparency/sync?organization_id=${encodeURIComponent(orgId)}`, {
      method: "POST",
    }),
  listMerkleLeaves: (orgId: string) =>
    apiFetch<MerkleLeafItem[]>(`/transparency/leaves?organization_id=${encodeURIComponent(orgId)}`),
  createTransparencyCheckpoint: (orgId: string) =>
    apiFetch<{ checkpoint: TransparencyCheckpointItem; witness_record: WitnessRecordItem }>(
      "/transparency/checkpoints",
      {
        method: "POST",
        body: JSON.stringify({ organization_id: orgId, sync_audit_records: true }),
      }
    ),
  listTransparencyCheckpoints: (orgId: string) =>
    apiFetch<TransparencyCheckpointItem[]>(
      `/transparency/checkpoints?organization_id=${encodeURIComponent(orgId)}`
    ),
  listWitnessRecords: (orgId: string) =>
    apiFetch<WitnessRecordItem[]>(`/transparency/witnesses?organization_id=${encodeURIComponent(orgId)}`),
  getInclusionProof: (orgId: string, leafIndex: number) =>
    apiFetch<Record<string, unknown>>(
      `/transparency/inclusion-proof/${leafIndex}?organization_id=${encodeURIComponent(orgId)}`
    ),
  verifyTransparencyIntegrity: (orgId: string) =>
    apiFetch<TransparencyVerifyResponse>(`/transparency/verify?organization_id=${encodeURIComponent(orgId)}`),
  simulateSplitViewDemo: () =>
    apiFetch<Record<string, unknown>>("/transparency/simulate-split-view", { method: "POST" }),

  runPolicySynthesis: (orgId: string, extraTraces: Array<Record<string, unknown>> = []) =>
    apiFetch<{ run: Record<string, unknown>; candidates: PolicyCandidateItem[]; report: Record<string, unknown> }>(
      "/policy-synthesis/run",
      {
        method: "POST",
        body: JSON.stringify({
          organization_id: orgId,
          include_formal_counterexamples: true,
          extra_traces: extraTraces,
        }),
      }
    ),
  listSynthesisCandidates: (orgId: string) =>
    apiFetch<PolicyCandidateItem[]>(`/policy-synthesis/candidates?organization_id=${encodeURIComponent(orgId)}`),
  approveSynthesisCandidate: (orgId: string, candidateId: string, note: string) =>
    apiFetch<Record<string, unknown>>(
      `/policy-synthesis/candidates/${candidateId}/approve?organization_id=${encodeURIComponent(orgId)}`,
      { method: "POST", body: JSON.stringify({ reviewer_note: note }) }
    ),
  rollbackSynthesisCandidate: (orgId: string, candidateId: string, note: string) =>
    apiFetch<Record<string, unknown>>(
      `/policy-synthesis/candidates/${candidateId}/rollback?organization_id=${encodeURIComponent(orgId)}`,
      { method: "POST", body: JSON.stringify({ reviewer_note: note }) }
    ),

  listArenaScenarios: (orgId: string) =>
    apiFetch<ArenaScenarioItem[]>(`/arena/scenarios?organization_id=${encodeURIComponent(orgId)}`),
  runArenaScenario: (orgId: string, scenarioKey: string, defenseMode: string) =>
    apiFetch<ArenaRunItem>(`/arena/scenarios/${scenarioKey}/run`, {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId, defense_mode: defenseMode }),
    }),
  runArenaSuite: (orgId: string, modes = ["AEGISMESH_FULL", "UNPROTECTED"]) =>
    apiFetch<{ total_runs: number; modes: Record<string, Record<string, number>>; runs: ArenaRunItem[] }>(
      "/arena/run-suite",
      {
        method: "POST",
        body: JSON.stringify({ organization_id: orgId, defense_modes: modes }),
      }
    ),
  listArenaRuns: (orgId: string) =>
    apiFetch<ArenaRunItem[]>(`/arena/runs?organization_id=${encodeURIComponent(orgId)}`),
  getMcpTransportHealth: (orgId: string) =>
    apiFetch<Record<string, unknown>>(`/mcp/transport-health?organization_id=${encodeURIComponent(orgId)}`),
};

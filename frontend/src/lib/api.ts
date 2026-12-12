import type {
  AgentItem,
  AnalyticsReport,
  ApprovalRequestItem,
  AuditIntegrityReport,
  AuditLedger,
  DeagGraphResponse,
  DecisionItem,
  DelegationPair,
  EffectItem,
  ExperimentItem,
  HealthStatus,
  McpToolManifestItem,
  PolicyItem,
  SecurityAlertItem,
  TaskItem,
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
};

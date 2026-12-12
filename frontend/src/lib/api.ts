import type {
  AgentItem,
  AnalyticsReport,
  AuditIntegrityReport,
  AuditLedger,
  DeagGraphResponse,
  DecisionItem,
  DelegationPair,
  EffectItem,
  ExperimentItem,
  HealthStatus,
  PolicyItem,
  SecurityAlertItem,
  TaskItem,
  WorkspaceBootstrap,
} from "./types";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://127.0.0.1:8000/api/v1";

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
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
  bootstrap: () => apiFetch<WorkspaceBootstrap>("/auth/bootstrap", { method: "POST", body: JSON.stringify({}) }),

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
  listDelegations: (orgId: string, taskId?: string) => {
    const q = taskId ? `&task_id=${encodeURIComponent(taskId)}` : "";
    return apiFetch<DelegationPair[]>(`/delegations?organization_id=${encodeURIComponent(orgId)}${q}`);
  },
  createDelegation: (payload: Record<string, unknown>) =>
    apiFetch<DelegationPair>("/delegations", { method: "POST", body: JSON.stringify(payload) }),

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
  runBenchmarks: (orgId: string, userId: string, repeats = 2) =>
    apiFetch<{ runs: Array<Record<string, unknown>> }>("/experiments", {
      method: "POST",
      body: JSON.stringify({ organization_id: orgId, owner_user_id: userId, repeats }),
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

export interface WorkspaceBootstrap {
  organization: { id: string; name: string; slug: string };
  user: { id: string; email: string; full_name: string; role: string };
  active_policy: { id: string; name: string; version: number };
  access_token: string;
}

export interface HealthStatus {
  status: string;
  service: string;
  environment: string;
  database: string;
  active_policy_version: string | null;
  audit_chain_integrity: string;
}

export interface AgentCapability {
  id: string;
  task_id: string;
  delegation_id: string;
  issuer_agent_id: string;
  allowed_actions: string[];
  allowed_resources: string[];
  max_uses: number;
  uses_count: number;
  expires_at: string;
  is_revoked: boolean;
}

export interface AgentItem {
  id: string;
  organization_id: string;
  name: string;
  role_type: string;
  identity_uri: string;
  public_key_pem: string;
  key_algorithm: string;
  status: string;
  metadata_json: Record<string, unknown>;
  created_at: string;
  capabilities?: AgentCapability[];
}

export interface TaskItem {
  id: string;
  organization_id: string;
  owner_user_id: string;
  title: string;
  purpose: string;
  status: string;
  created_at: string;
}

export interface DelegationPair {
  delegation: {
    id: string;
    organization_id: string;
    task_id: string;
    parent_agent_id: string;
    child_agent_id: string;
    parent_delegation_id: string | null;
    status: string;
    rejection_reason: string | null;
    created_at: string;
  };
  capability: {
    id: string;
    delegation_id: string;
    task_id: string;
    issuer_agent_id: string;
    subject_agent_id: string;
    allowed_actions: string[];
    allowed_resources: string[];
    max_uses: number;
    uses_count: number;
    nonce: string;
    expires_at: string;
    signature_b64: string;
    is_revoked: boolean;
  } | null;
}

export interface PolicyItem {
  id: string;
  organization_id: string;
  name: string;
  version: number;
  is_active: boolean;
  policy_definition: Record<string, unknown>;
  created_at: string;
}

export interface DecisionItem {
  id: string;
  task_id: string;
  principal_agent_id: string;
  capability_id: string | null;
  action: string;
  resource: string;
  provenance_summary: Record<string, unknown>;
  decision: "ALLOW" | "DENY" | "REQUIRE_APPROVAL";
  reason_code: string;
  reason_detail: string;
  latency_ms: number;
  prev_hash: string;
  record_hash: string;
  created_at: string;
}

export interface EffectItem {
  id: string;
  organization_id: string;
  execution_event_id: string;
  resource_uri: string;
  before_state_hash: string;
  after_state_hash: string;
  state_mutated: boolean;
  state_diff_summary: Record<string, unknown>;
  verified_by: string;
  prev_hash: string;
  record_hash: string;
  created_at: string;
}

export interface ExecutionItem {
  id: string;
  task_id: string;
  agent_id: string;
  decision_id: string;
  action: string;
  resource: string;
  execution_status: string;
  prev_hash: string;
  record_hash: string;
  created_at: string;
}

export interface AuditLedger {
  decisions: DecisionItem[];
  executions: ExecutionItem[];
  effects: EffectItem[];
  provenance: Array<{
    id: string;
    task_id: string;
    source_type: string;
    source_id: string;
    destination_agent_id: string;
    edge_type: string;
    integrity_label: string;
    prev_hash: string;
    record_hash: string;
    created_at: string;
  }>;
}

export interface AuditIntegrityReport {
  valid: boolean;
  total_records: number;
  tables: Array<{
    table: string;
    total_records: number;
    verified_records: number;
    valid: boolean;
    errors: Array<{ table: string; record_id: string; error: string }>;
  }>;
}

export interface SecurityAlertItem {
  id: string;
  organization_id: string;
  task_id: string | null;
  event_id: string | null;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  classification: string;
  description: string;
  ml_anomaly_score: number | null;
  status: string;
  created_at: string;
}

export interface DeagGraphResponse {
  task: { id: string; title: string; purpose: string; status: string };
  nodes: Array<{ id: string; type: string; data: Record<string, unknown> }>;
  edges: Array<{ id: string; source: string; target: string; label?: string; data?: Record<string, unknown> }>;
  raw_provenance_events: Array<{
    id: string;
    source_type: string;
    source_id: string;
    destination_agent_id: string;
    edge_type: string;
    integrity_label: string;
    payload_hash: string;
    record_hash: string;
    created_at: string;
  }>;
}

export interface ExperimentItem {
  id: string;
  organization_id: string;
  name: string;
  scenario_suite: string;
  defense_mode: string;
  configuration: Record<string, unknown>;
  dataset_version: string;
  model_version: string;
  status: string;
  sample_size: number;
  metrics: Record<string, number>;
  confidence_intervals?: Record<string, { mean?: number; std?: number; ci95_low?: number; ci95_high?: number }>;
  created_at: string;
}

export interface McpToolManifestItem {
  id: string;
  organization_id: string;
  server_name: string;
  tool_name: string;
  description: string;
  input_schema: Record<string, unknown>;
  descriptor_hash: string;
  risk_tier: string;
  status: string;
  created_at: string;
}

export interface ApprovalRequestItem {
  id: string;
  organization_id: string;
  task_id: string;
  task_title: string;
  decision_id: string;
  agent_id: string;
  agent_name: string;
  action: string;
  resource: string;
  request_payload: Record<string, unknown>;
  taint_context: Record<string, unknown>;
  status: string;
  reviewer_user_id: string | null;
  reviewer_note: string | null;
  override_signature: string | null;
  created_at: string;
  resolved_at: string | null;
}

export interface AnalyticsReport {
  status: string;
  message?: string;
  model_note?: string;
  window_count: number;
  train_size?: number;
  test_size?: number;
  feature_names: string[];
  isolation_forest: {
    precision: number;
    recall: number;
    f1: number;
    fpr: number;
    roc_auc: number | null;
  } | null;
  random_forest: {
    precision: number;
    recall: number;
    f1: number;
    fpr: number;
    roc_auc: number | null;
  } | null;
  feature_importances?: Array<{ feature: string; importance: number }>;
  anomalies: Array<{
    task_id: string;
    task_title: string;
    agent_id: string;
    agent_name: string;
    anomaly_score: number;
    flagged_anomalous: boolean;
    observed_label: string;
    features: Record<string, number>;
  }>;
}

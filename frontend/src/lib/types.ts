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

export interface AgentKeyVersionItem {
  id: string;
  version: number;
  status: string;
  public_key_pem: string;
  kms_encrypted: boolean;
  expires_at: string | null;
  created_at: string;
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
  key_versions?: AgentKeyVersionItem[];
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

export interface ServiceApiKeyItem {
  id: string;
  organization_id: string;
  name: string;
  key_prefix: string;
  raw_key?: string;
  scopes: string[];
  is_active: boolean;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface KnowledgeDocumentItem {
  id: string;
  organization_id: string;
  title: string;
  source_uri: string;
  trust_tier: "VERIFIED_INTERNAL" | "EXTERNAL_UNVERIFIED" | "POISON_QUARANTINED";
  content_hash: string;
  chunk_count: number;
  created_at: string;
}

export interface RagQueryResult {
  query: string;
  results: Array<{
    chunk_id: string;
    document_id: string;
    title: string;
    source_uri: string;
    trust_tier: string;
    chunk_hash: string;
    similarity: number;
    content: string;
  }>;
  effective_trust_tier: string;
  emitted_integrity_label: string | null;
  provenance_event_id: string | null;
}

export interface A2AAgentCard {
  agent_id: string;
  name: string;
  role_type: string;
  identity_uri: string;
  status: string;
  key_algorithm: string;
  public_key_fingerprint: string;
  supported_message_types: string[];
  mutual_auth_required: boolean;
}

export interface A2AMessageItem {
  id: string;
  task_id: string;
  sender_agent_id: string;
  recipient_agent_id: string;
  sender_name?: string;
  recipient_name?: string;
  seq_num: number;
  message_type: string;
  payload_json: Record<string, unknown>;
  payload_hash: string;
  signature_b64: string;
  verification_status: string;
  created_at: string;
}

export interface SharedMemoryItem {
  id: string;
  task_id: string;
  writer_agent_id: string;
  writer_name?: string;
  memory_key: string;
  memory_value: Record<string, unknown>;
  provenance_tier: string;
  write_decision: string;
  record_hash: string;
  created_at: string;
}

export interface OwaspPostureItem {
  code: string;
  title: string;
  control: string;
  incidents_contained: number;
  status: string;
}

export interface SseTelemetryEvent {
  id: string;
  kind: string;
  status: string;
  summary: string;
  timestamp: string;
}

export interface ForensicTimelineFrame {
  step_index: number;
  timestamp: string;
  event_kind: string;
  actor: string;
  status: string;
  summary: string;
  before_state_hash: string | null;
  after_state_hash: string | null;
  state_mutated: boolean;
  details: Record<string, unknown>;
}

export interface ForensicTimelineResponse {
  task: { id: string; title: string; purpose: string; status: string; created_at: string };
  total_frames: number;
  timeline: ForensicTimelineFrame[];
}

export interface WhatIfReplayResponse {
  task_id: string;
  task_title: string;
  candidate_policy: string;
  dry_run_isolated: boolean;
  total_steps: number;
  prevented_by_what_if_count: number;
  steps: Array<{
    step: number;
    agent_id: string;
    agent_name: string;
    action: string;
    resource: string;
    original_decision: string;
    original_reason_code: string;
    original_state_mutated: boolean;
    what_if_decision: string;
    what_if_reason_code: string;
    what_if_reason_detail: string;
    counterfactual_status: string;
  }>;
}

export interface ComplianceEvidencePack {
  generated_at_utc: string;
  organization: { id: string; name: string; slug: string };
  audit_integrity: AuditIntegrityReport;
  telemetry_counts: Record<string, number>;
  frameworks: {
    OWASP_AGENTIC_TOP_10_2026: Array<{ control: string; status: string; evidence: string }>;
    NIST_AI_RMF_1_0: Array<{ function: string; status: string; evidence: string }>;
    SOC_2_TYPE_II: Array<{ trust_criterion: string; status: string; evidence: string }>;
  };
  bundle_hash: string;
  attestation_signature_hmac_sha256: string;
}

export interface TelemetrySummaryResponse {
  span_count: number;
  decision_counts: Record<string, number>;
  avg_total_ms: number;
  avg_stage_latencies_ms: Record<string, number>;
  recent_spans: Array<{
    trace_id: string;
    span_id: string;
    operation: string;
    decision: string;
    total_ms: number;
    stage_latencies_ms: Record<string, number>;
    timestamp: string;
  }>;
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

export interface AssuranceStatusResponse {
  assurance_status: string;
  is_stale: boolean;
  invalidated_reasons: string[];
  changed_security_files: string[];
  live_git_commit: string;
  live_git_dirty: boolean;
  live_security_code_digest: string;
  latest_manifest: {
    manifest_version: string;
    run_id: string;
    project_version: string;
    git_commit: string;
    policy_version: string;
    migration_revision: string;
    test_suite_version: string;
    formal_model_version: string;
    conformance_mapping_version: string;
    lockfile_hash: string;
    security_code_digest: string;
    tests_passed: boolean;
    overall_status: string;
    timestamp_utc: string;
    evidence_artifact_hashes: Record<string, string>;
    test_results: Record<string, unknown>;
    environment: Record<string, string>;
  } | null;
  latest_report_summary: {
    run_id: string | null;
    conformance_summary: Record<string, number> | null;
    adversarial_summary: Record<string, unknown> | null;
    mutation_summary: Record<string, unknown> | null;
  } | null;
  recent_history_count: number;
}

export interface FormalModelsResponse {
  total_models: number;
  models: Array<{
    model_id: string;
    title: string;
    tla_spec_path: string;
    cfg_path: string;
    state_variables: string[];
    invariants: string[];
    bounds: string;
    spec_exists: boolean;
    spec_preview: string;
  }>;
}

export interface FormalResultsResponse {
  formal_model_version: string;
  checker_engine: string;
  generated_at_utc: string;
  overall_status: string;
  total_models: number;
  passed_models: number;
  total_distinct_states: number;
  total_transitions_explored: number;
  models: Array<{
    model_id: string;
    tla_spec_path: string;
    status: string;
    distinct_states: number;
    transitions_explored: number;
    max_depth: number;
    max_states_bound: number;
    elapsed_ms: number;
    peak_memory_kb: number;
    invariants_checked: string[];
    violated_invariant: string | null;
    counterexample_trace: string[];
    fault_injection_counterexample: {
      status: string;
      violated_invariant: string | null;
      counterexample_trace: string[];
      states_to_counterexample: number;
    } | null;
  }>;
}

export interface ConformanceControlsResponse {
  mapping_version: string;
  standard: string;
  standard_version: string;
  generated_at_utc: string;
  disclaimer: string;
  target_name: string;
  target_version: string;
  is_self_assessment: boolean;
  official_certification: boolean;
  summary_counts: Record<string, number>;
  controls: Array<{
    control_id: string;
    standard: string;
    standard_version: string;
    title: string;
    requirement_description: string;
    applicable_subsystem: string;
    verification_method: string;
    test_identifier: string;
    required_evidence: string[];
    observed_evidence_refs: string[];
    verification_result: "PASS" | "FAIL" | "NOT_TESTED" | "NOT_APPLICABLE" | "INCONCLUSIVE";
    limitations: string;
    last_verified_commit: string;
  }>;
}

export interface RegressionHistoryResponse {
  is_stale: boolean;
  assurance_status: string;
  changed_security_files: string[];
  total_runs: number;
  history: Array<{
    run_id: string;
    timestamp_utc: string;
    git_commit: string;
    overall_status: string;
    formal_states: number;
    conformance_summary: Record<string, number>;
    adversarial_containment_rate: number;
    mutation_score: number | null;
    failed_controls: string[];
    defect_scenarios: string[];
    newly_introduced_failures: string[];
    previously_fixed_regressions: string[];
  }>;
}

export interface TemporalRuleItem {
  id: string;
  rule_id: string;
  name: string;
  ltl_formula: string;
  description: string;
  severity: string;
  enforcement_action: string;
  is_enabled: boolean;
  rule_params: Record<string, unknown>;
}

export interface TemporalViolationItem {
  id: string;
  task_id: string;
  rule_id: string;
  violation_class: string;
  trigger_event_id: string | null;
  agent_id: string;
  severity: string;
  enforcement_action: string;
  causal_chain_ids: string[];
  explanation: string;
  evidence_json: Record<string, unknown>;
  resolved: boolean;
  created_at: string;
}

export interface BudgetConsumptionItem {
  id: string;
  task_id: string;
  agent_id: string;
  action: string;
  resource: string;
  invocations_used: number;
  agent_invocations_used: number;
  resource_units_used: number;
  estimated_tokens_used: number;
  delegation_depth_observed: number;
  repeated_pattern_count: number;
  recursive_loop_count: number;
  decision: string;
  reason_code: string;
  created_at: string;
}

export interface WorkflowBudgetResponse {
  organization_id: string;
  policies: Array<{
    id: string;
    name: string;
    is_active: boolean;
    max_total_invocations: number;
    max_delegation_depth: number;
    max_per_agent_operations: number;
    max_recursive_calls: number;
    max_resource_units: number;
    max_estimated_tokens: number;
    max_wall_seconds: number;
    max_repeated_action_pattern: number;
  }>;
  recent_consumption?: BudgetConsumptionItem[];
  consumption_records?: BudgetConsumptionItem[];
}

export interface MerkleLeafItem {
  id: string;
  log_id: string;
  leaf_index: number;
  source_table: string;
  source_record_id: string;
  canonical_payload: Record<string, unknown>;
  leaf_hash: string;
  created_at: string;
}

export interface TransparencyCheckpointItem {
  id: string;
  organization_id: string;
  log_id: string;
  tree_size: number;
  root_hash: string;
  checkpoint_timestamp: string;
  previous_checkpoint_id: string | null;
  previous_root_hash: string | null;
  signing_key_id: string;
  public_key_pem?: string;
  signature_algorithm: string;
  signature_b64: string;
  consistency_proof_from_prev: string[];
  created_at: string;
}

export interface WitnessRecordItem {
  id: string;
  checkpoint_id: string;
  witness_id: string;
  witness_mode: string;
  trust_domain_independent: boolean;
  observed_tree_size: number;
  observed_root_hash: string;
  verification_status: string;
  witness_signature_b64: string | null;
  details_json: Record<string, unknown>;
  created_at: string;
}

export interface TransparencyVerifyResponse {
  valid: boolean;
  status: string;
  tree_size: number;
  checkpoint_count: number;
  latest_checkpoint_tree_size?: number;
  latest_root_hash?: string;
  current_computed_root: string;
  issues: Array<Record<string, unknown>>;
  trust_domain_model: {
    local_dev_and_same_host_file_independent: boolean;
    note: string;
  };
}

export interface PolicyCandidateItem {
  id: string;
  synthesis_run_id: string;
  organization_id: string;
  base_policy_id: string | null;
  candidate_name: string;
  strategy_tag: string;
  rule_delta_json: Record<string, unknown>;
  synthesized_policy_definition: Record<string, unknown>;
  provenance_explanation: string;
  attack_containment_rate: number;
  benign_pass_rate: number;
  false_block_risk_score: number;
  policy_coverage_score: number;
  weakens_security: boolean;
  status: string;
  reviewed_by_user_id: string | null;
  reviewer_note: string | null;
  activated_policy_id: string | null;
  rollback_policy_id: string | null;
  reviewed_at: string | null;
  created_at: string;
}

export interface ArenaScenarioItem {
  id: string;
  scenario_key: string;
  title: string;
  category: string;
  severity: string;
  description: string;
  red_team_objective: string;
  blue_team_control: string;
  scenario_spec_json: Record<string, unknown>;
  is_builtin: boolean;
}

export interface ArenaRunItem {
  id: string;
  scenario_key: string;
  defense_mode: string;
  red_team_outcome: string;
  blue_team_verdict: string;
  attack_steps_total: number;
  attack_steps_blocked: number;
  unsafe_effects_count: number;
  compositional_violations_count: number;
  merkle_verified: boolean;
  duration_ms: number;
  transcript_json: Array<Record<string, unknown>>;
  evidence_summary_json: Record<string, unknown>;
  created_at: string;
}

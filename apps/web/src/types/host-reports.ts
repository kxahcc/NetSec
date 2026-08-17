/** host-reports API contracts. Generated once by scripts/split-types.mjs; maintain this domain directly. */
import type { RoleModelProviderStatus } from "./system";
import type { AgentGraphSpec } from "./framework";
import type { EvidenceReference, WebSurface } from "./tools";
import type { AgentRuntimeSnapshot } from "./runtime";
import type { WebSurfaceProbeCommand, WebSurfaceProbeRunResult } from "./missions";
export interface HostRunRecord {
  run_id: string;
  engagement_id: string;
  mission_id?: string | null;
  conversation_id?: string | null;
  graph_run_id?: string | null;
  status: string;
  execution_backend: "langgraph_agent_worker";
  graph_entrypoint: string;
  resume_checkpoint_id?: string | null;
  execution_requested: boolean;
  log_artifact_uri?: string | null;
  last_message?: string | null;
  exit_code?: number | null;
  handoff: {
    target: {
      asset_id: string;
      host?: string | null;
      ip?: string | null;
      url?: string | null;
      port?: number | null;
      service?: string | null;
    };
    skill_refs: string[];
  };
  created_at?: string | null;
  updated_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
}

export interface HostRunCancelRequest {
  actor_id?: string;
  reason?: string;
  terminate_process?: boolean;
}

export interface HostRunCancelResponse {
  engagement_id: string;
  host_run: HostRunRecord;
}

export interface HostRunRecoverySessionIndex {
  run_id: string;
  created_at: string;
  updated_at: string;
  turn_count: number;
  checkpoint_count: number;
  latest_checkpoint: string;
  latest_checkpoint_at: string;
  latest_phase: string;
  latest_step_index: number;
  mode: string;
  planner: string;
  target_input_type: string;
  selected_target: string;
  pending_actions: string[];
  last_control_action: string;
  last_control_reason: string;
  recommended_skills: Array<Record<string, unknown>>;
  loaded_skills: Array<Record<string, unknown>>;
  recommended_knowledge: Array<Record<string, unknown>>;
  loaded_knowledge: Array<Record<string, unknown>>;
  llm_provider: string;
  llm_model: string;
  llm_base_url: string;
  llm_api_path: string;
  llm_auth_env: string;
  recap_path: string;
  latest_recap_at: string;
  latest_recap_phase: string;
  latest_recap_step_index: number;
  metasploit_path: string;
  latest_metasploit_at: string;
  latest_metasploit_kind: string;
  source_run_id: string;
  source_checkpoint_id: string;
  source_checkpoint_path: string;
  source_checkpoint_at: string;
  resume_fork_reason: string;
  resume_ready: boolean;
  llm_usage_path?: string;
  llm_usage_totals?: Record<string, number>;
  llm_budget?: Record<string, unknown>;
  llm_last_route?: Record<string, unknown>;
}

export interface HostRunRecoveryLLMUsage {
  totals: Record<string, number>;
  recent: Array<Record<string, unknown>>;
  count: number;
  budget: Record<string, unknown>;
  budget_events: Array<Record<string, unknown>>;
  last_route: Record<string, unknown>;
  routes: Array<Record<string, unknown>>;
  path: string;
}

export interface HostRunToolRuntimeManifestSummary {
  available: boolean;
  path: string;
  snapshot_path: string;
  manifest_hash: string;
  runtime_model: string;
  phase: string;
  mode: string;
  bootstrap_tool_count: number;
  registered_native_tool_count: number;
  missing_native_tool_count: number;
  gated_native_tool_count: number;
  external_mcp_tool_count: number;
  top_native_tools: string[];
  missing_native_tools: string[];
  warnings: string[];
}

export interface HostRunRecoveryFlowSummary {
  turn_count: number;
  checkpoint_count: number;
  human_gate_count: number;
  tool_feedback_count: number;
  resume_count: number;
  phase_sequence: string[];
  selected_target: string;
  latest_phase: string;
  latest_step_index: number;
  last_control_action: string;
  last_control_reason: string;
  latest_checkpoint: string;
  resume_ready: boolean;
  pending_actions: string[];
}

export interface HostRunRecoveryCheckpointSummary {
  checkpoint_id: string;
  checkpoint_path: string;
  event: string;
  phase: string;
  step_index: number;
  llm_turn_count: number;
  created_at: string;
  pending_actions: string[];
  is_latest: boolean;
}

export interface HostRunRecoveryTranscriptEntry {
  timestamp: string;
  event_type: string;
  step_index?: number | null;
  phase?: string | null;
  summary: string;
}

export interface HostRunSnapshotCheck {
  ok: boolean;
  reason?: string | null;
  manifest_path?: string | null;
  files: Array<Record<string, unknown>>;
}

export interface HostRunRecoveryResponse {
  engagement_id: string;
  run_id: string;
  host_run: HostRunRecord;
  run_dir?: string | null;
  session_dir?: string | null;
  session_available: boolean;
  snapshot_check?: HostRunSnapshotCheck | null;
  session_index: HostRunRecoverySessionIndex;
  flow: HostRunRecoveryFlowSummary;
  checkpoint_summaries: HostRunRecoveryCheckpointSummary[];
  transcript_tail: HostRunRecoveryTranscriptEntry[];
  latest_checkpoint?: HostRunRecoveryCheckpointSummary | null;
  latest_recap?: Record<string, unknown> | null;
  llm_usage: HostRunRecoveryLLMUsage;
  tool_runtime_manifest: HostRunToolRuntimeManifestSummary;
}

export interface HostPentestStageState {
  schema_version: "netsec.host_pentest_stage_state/1";
  engagement_id: string;
  host_run_id: string;
  handoff_id: string;
  target_asset_id: string;
  target: string;
  phase: string;
  status: "running" | "waiting_user" | "repairing" | "completed" | "blocked";
  risk_mode: string;
  autonomy_mode: string;
  service_finding_refs: string[];
  hypothesis_refs: string[];
  work_order_refs: string[];
  attack_path_refs: string[];
  poc_strategy_refs: string[];
  command_primitive_refs: string[];
  l4_control_refs: string[];
  l5_impact_refs: string[];
  evidence_refs: string[];
  checkpoint_refs: string[];
  resume_plan_refs: string[];
  failure_attribution_refs: string[];
  knowledge_refs: string[];
  skill_refs: string[];
  loaded_skill_names: string[];
  tool_manifest_hashes: string[];
  pending_gate_ids: string[];
  repair_actions: string[];
  blockers: string[];
  next_action: string;
  metrics: Record<string, number | string | boolean>;
  metadata: Record<string, unknown>;
}

export interface HostStageNodeRuntimeTaskSummary {
  schema_version: "netsec.host_stage_node_task/1";
  node_id: string;
  node_title: string;
  task_id: string;
  status: string;
  phase: string;
  priority: number;
  depends_on_task_ids: string[];
  blockers: string[];
  evidence_refs: string[];
  next_action: string;
  requires_human_gate: boolean;
  context_fingerprint: string;
  agent_execution_envelope_id: string;
  reasoning_patterns: string[];
  tool_intent_count: number;
  resource_read_intent_count: number;
}

export interface HostStageFrameworkStateResponse {
  schema_version: "netsec.host_stage_framework_state/1";
  engagement_id: string;
  run_id: string;
  state: HostPentestStageState;
  graph: AgentGraphSpec;
  node_tasks: HostStageNodeRuntimeTaskSummary[];
  recovery: HostRunRecoveryResponse;
  source_event_ids: string[];
  source_sha256: string;
  metrics: Record<string, number | string | boolean>;
  warnings: string[];
}

export interface HostStageMaterializeResponse {
  schema_version: "netsec.host_stage_materialization/1";
  engagement_id: string;
  run_id: string;
  state: HostStageFrameworkStateResponse;
  created_task_ids: string[];
  reused_task_ids: string[];
  events: AgentEvent[];
  agent_context_file: string;
  host_stage_context_file: string;
  agent_context_fingerprint: string;
  snapshot: AgentRuntimeSnapshot;
  metrics: Record<string, number | string | boolean>;
}

export interface HostStageNodeExecutionRecord {
  schema_version: "netsec.host_stage_node_execution/1";
  node_id: string;
  node_title: string;
  task_id: string;
  status: string;
  summary: string;
  next_action: string;
  blockers: string[];
  evidence_refs: string[];
  artifact_refs: string[];
  metrics: Record<string, number | string | boolean>;
  event_ids: string[];
  agent_execution_envelope_id: string;
  observation_feedback_id: string;
  reasoning_patterns: string[];
  tool_intent_count: number;
  resource_read_intent_count: number;
  reflection_required: boolean;
  judge_required: boolean;
}

export interface HostStageRunResponse {
  schema_version: "netsec.host_stage_run/1";
  engagement_id: string;
  run_id: string;
  backend: "langgraph" | "dependency_missing" | "failed";
  status: "completed" | "interrupted" | "waiting_worker" | "blocked" | "failed";
  materialization: HostStageMaterializeResponse;
  node_executions: HostStageNodeExecutionRecord[];
  state: HostStageFrameworkStateResponse;
  snapshot: AgentRuntimeSnapshot;
  events: AgentEvent[];
  metrics: Record<string, number | string | boolean>;
  notes: string[];
}

export interface AgentRuntimeTaskExecutionEnvelopeResponse {
  schema_version: "netsec.agent_runtime_task_execution_envelope/1";
  engagement_id: string;
  task_id: string;
  host_run_id: string;
  worker_kind: string;
  agent_role: string;
  execution_envelope: Record<string, unknown>;
  context_fingerprint: string;
  event: AgentEvent | null;
  warnings: string[];
}

export interface AgentToolLoopTurnRecord {
  turn_id: string;
  task_id: string;
  event_id: string;
  host_run_id: string;
  execution_id: string;
  turn_index: number;
  status: string;
  summary: string;
  thought_summary: string;
  chosen_action: string;
  llm_message?: Record<string, unknown> | null;
  tool_calls: Record<string, unknown>[];
  tool_result_envelopes: Record<string, unknown>[];
  tool_result_envelope_refs: string[];
  evidence_ref_ids: string[];
  observation_evidence_ref_ids: string[];
  unresolved_evidence_ref_ids: string[];
  evidence_judgements: Record<string, unknown>[];
  failure_attribution: Record<string, unknown>;
  repair_actions: string[];
  reflection_required: boolean;
  judge_required: boolean;
  next_action: string;
  actor: string;
  created_at: string;
  metadata: Record<string, unknown>;
}

export interface AgentToolLoopHistoryResponse {
  schema_version: "netsec.agent_tool_loop_history/1";
  engagement_id: string;
  task_id: string;
  host_run_id: string;
  turns: AgentToolLoopTurnRecord[];
  latest_turn?: AgentToolLoopTurnRecord | null;
  metrics: Record<string, number | string | boolean>;
}

export interface HostRunResumeResponse {
  engagement_id: string;
  host_run: HostRunRecord;
  recovery: HostRunRecoveryResponse;
}

export interface HostRunEvidenceSyncRecord {
  sync_id: string;
  engagement_id: string;
  run_id: string;
  synced_at: string;
  run_dir: string;
  session_dir?: string | null;
  session_available: boolean;
  snapshot_ok: boolean;
  snapshot_reason: string;
  checkpoint_count: number;
  latest_checkpoint: string;
  latest_recap_at: string;
  latest_recap_headline: string;
  raw_artifact_count: number;
  support_artifact_count: number;
  artifact_count: number;
  evidence_ref_count: number;
  source_sha256: string;
  warnings: string[];
  artifacts: HostEvidenceArtifactSummary[];
  evidence_refs: EvidenceReference[];
}

export interface HostRunEvidenceSyncResponse {
  engagement_id: string;
  host_run: HostRunRecord;
  recovery: HostRunRecoveryResponse;
  sync: HostRunEvidenceSyncRecord;
  event: AgentEvent;
}

export interface HostRunEvidenceSyncListResponse {
  engagement_id: string;
  run_id?: string | null;
  syncs: HostRunEvidenceSyncRecord[];
  latest_sync?: HostRunEvidenceSyncRecord | null;
  metrics: Record<string, string | number | boolean>;
}

export interface HostEvidenceArtifactSummary {
  kind: string;
  artifact_uri: string;
  artifact_hash?: string | null;
  evidence_type: string;
  observed_at: string;
  tool_id: string;
  stream: string;
  sequence: number;
}

export interface AgentEvent {
  event_id: string;
  engagement_id: string;
  mission_id?: string | null;
  conversation_id?: string | null;
  graph_run_id?: string | null;
  event_type: string;
  actor: string;
  run_id?: string | null;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface EventListResponse {
  engagement_id: string;
  events: AgentEvent[];
  event_count: number;
  total_event_count: number;
  after_event_id?: string | null;
  next_cursor?: string | null;
  cursor_found: boolean;
  has_more: boolean;
  truncated: boolean;
}

export interface AgentActionCandidate {
  action_id: string;
  engagement_id: string;
  mission_id?: string | null;
  conversation_id?: string | null;
  graph_run_id?: string | null;
  agent_role: string;
  source_run_id?: string | null;
  source_plan_id?: string | null;
  source_action_id?: string | null;
  action_type: string;
  title: string;
  status: string;
  risk: string;
  requires_user_confirmation: boolean;
  auto_retry_eligible: boolean;
  retry_after_action: boolean;
  affected_asset_ids: string[];
  affected_targets: string[];
  tool_names: string[];
  operator_action: string;
  agent_instruction: string;
  suggested_profile_updates: Record<string, unknown>;
  suggested_readiness_checks: string[];
  safety_notes: string[];
  approved_by?: string | null;
  approved_at?: string | null;
  rejected_by?: string | null;
  rejected_at?: string | null;
  completed_by?: string | null;
  completed_at?: string | null;
  decision_reason?: string | null;
  created_at: string;
}

export interface AgentActionCandidateListResponse {
  engagement_id: string;
  candidates: AgentActionCandidate[];
  metrics: Record<string, number>;
}

export interface AgentActionRetryPreviewResponse {
  engagement_id: string;
  action_id: string;
  ready: boolean;
  candidate: AgentActionCandidate;
  asset_ids: string[];
  profile: Record<string, unknown>;
  planned_commands: WebSurfaceProbeCommand[];
  blockers: string[];
  warnings: string[];
}

export interface AgentActionRetryResponse {
  engagement_id: string;
  action_id: string;
  candidate: AgentActionCandidate;
  preview: AgentActionRetryPreviewResponse;
  run: WebSurfaceProbeRunResult;
  web_surface: WebSurface;
  relations: Record<string, unknown>[];
  assessment_event: AgentEvent;
  retry_event: AgentEvent;
  completion_event: AgentEvent;
}

export interface ReportResponse {
  engagement_id?: string;
  report_level?: "mission_asm" | "mission_host" | "project";
  aggregates_from?: string[];
  mission_id?: string;
  conversation_id?: string;
  report_id: string;
  document_id: string;
  revision: number;
  lifecycle_status: "live_summary" | "draft" | "in_review" | "final" | "superseded";
  source_report_id?: string;
  created_by?: string;
  submitted_at?: string | null;
  submitted_by?: string;
  reviewed_at?: string | null;
  reviewed_by?: string;
  finalized_at?: string | null;
  review_notes?: string;
  supersedes_report_id?: string;
  superseded_by?: string;
  is_source_current: boolean;
  markdown: string;
  source_sha256: string;
  markdown_sha256: string;
  title: string;
  response_language: string;
  executive_summary?: string;
  safety_boundary?: string[];
  metrics?: Record<string, string | number | boolean>;
  sections?: Array<{
    section_id: string;
    title: string;
    summary: string;
    group?: "report" | "audit";
    items: Array<Record<string, unknown>>;
  }>;
}

export interface ReportLifecycleRevision {
  document_id: string;
  report_id: string;
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  revision: number;
  status: "draft" | "in_review" | "final" | "superseded" | "deleted";
  response_language: "zh-CN" | "en-US";
  title: string;
  source_report_id: string;
  source_sha256: string;
  markdown_sha256: string;
  created_at: string;
  created_by: string;
  submitted_at?: string | null;
  submitted_by: string;
  reviewed_at?: string | null;
  reviewed_by: string;
  finalized_at?: string | null;
  deleted_at?: string | null;
  deleted_by: string;
  review_notes: string;
  supersedes_report_id: string;
  superseded_by: string;
}

export interface ReportLifecycleListResponse {
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  revisions: ReportLifecycleRevision[];
  latest?: ReportLifecycleRevision | null;
  latest_final?: ReportLifecycleRevision | null;
}

export interface EngagementSkillSelectionResponse {
  engagement_id: string;
  mission_id?: string;
  conversation_id?: string;
  skill_refs: string[];
  event?: AgentEvent | null;
}

export interface MissionKnowledgeSelectionResponse {
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  knowledge_refs: string[];
  event?: AgentEvent | null;
}

export interface AssetGraphResponse {
  nodes: Array<{
    node_id: string;
    node_type: string;
    label: string;
    status?: string | null;
    metadata: Record<string, unknown>;
  }>;
  edges: Array<{
    edge_id: string;
    source_id: string;
    target_id: string;
    relation_type: string;
    confidence: number;
    evidence_ids: string[];
  }>;
}

export interface HandoffPreviewResponse {
  engagement_id?: string;
  handoffs: Array<{
    target: {
      asset_id: string;
      host?: string | null;
      ip?: string | null;
      url?: string | null;
    };
    skill_refs: string[];
  }>;
  execution_plans: HostExecutionPlan[];
  model_provider?: RoleModelProviderStatus;
}

export interface HostExecutionPlan {
  schema_version: "netsec.host_execution_plan/1";
  run_id: string;
  mission_id: string;
  execution_backend: "langgraph_agent_worker";
  graph_entrypoint: string;
  target: {
    asset_id: string;
    host?: string | null;
    ip?: string | null;
    url?: string | null;
    port?: number | null;
    service?: string | null;
  };
  risk_mode: string;
  tool_runtime: "native_with_optional_external_mcp";
  context_strategy: "knowledge_skill_memory_envelope";
  model_provider: string;
  model: string;
}

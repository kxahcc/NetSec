/** framework API contracts. Generated once by scripts/split-types.mjs; maintain this domain directly. */
import type { AgentEvent } from "./host-reports";
export interface AgentFrameworkComponent {
  name: string;
  import_name: string;
  required: boolean;
  installed: boolean;
  version: string;
  purpose: string;
  status: string;
  remediation: string;
}

export interface AgentGraphNode {
  node_id: string;
  title: string;
  kind: string;
  agent_role: string;
  owns_tools: boolean;
  owns_attack_tools: boolean;
  state_reads: string[];
  state_writes: string[];
  netsec_service: string;
  framework_target: string;
  notes: string[];
}

export interface AgentGraphSpec {
  schema_version: string;
  graph_id: string;
  title: string;
  entrypoint: string;
  terminal_nodes: string[];
  state_contract: Record<string, string>;
  nodes: AgentGraphNode[];
  edges: Array<Record<string, string>>;
  invariants: string[];
  long_task_capabilities: string[];
  state_lanes: Array<Record<string, unknown>>;
  human_interrupts: Array<Record<string, unknown>>;
  checkpoint_policy: Record<string, unknown>;
  framework_target: string;
  metadata: Record<string, unknown>;
}

export interface AgentFrameworkOverviewResponse {
  status: {
    schema_version: string;
    target_runtime: string;
    ready: boolean;
    components: AgentFrameworkComponent[];
    notes: string[];
  };
  graph: AgentGraphSpec;
  host_graph: AgentGraphSpec;
  migration_plan: {
    schema_version: string;
    current_phase: string;
    mandatory_direction: string;
    keep_first_party: string[];
    migrate_to_langgraph: string[];
    migrate_to_langchain: string[];
    host_stage_policy: string;
    immediate_work_items: string[];
    risks: string[];
  };
}

export interface NetSecAgentGlobalState {
  schema_version: string;
  engagement_id: string;
  graph_thread_id: string;
  branch_id: string;
  parent_branch_id: string;
  current_node: string;
  current_phase: string;
  autonomy_mode: string;
  operator_intent: string;
  scope_snapshot_id: string;
  candidate_asset_ids: string[];
  approved_asset_ids: string[];
  web_assessment_id: string;
  selected_target_ids: string[];
  host_run_ids: string[];
  active_worker_ids: string[];
  pending_interrupt_ids: string[];
  evidence_refs: string[];
  knowledge_refs: string[];
  skill_refs: string[];
  loaded_skill_names: string[];
  tool_manifest_hashes: string[];
  conversation_memory_refs: string[];
  context_cache_key: string;
  blockers: string[];
  repair_actions: string[];
  next_action: string;
  metrics: Record<string, string | number | boolean>;
  updated_at: string;
  metadata: Record<string, unknown>;
}

export interface AgentGraphRunResponse {
  schema_version: string;
  run_id: string;
  backend: string;
  status: string;
  dry_run: boolean;
  initial_state_sha256: string;
  final_state_sha256: string;
  final_state: NetSecAgentGlobalState;
  node_runs: Array<{
    node_id: string;
    title: string;
    status: string;
    phase: string;
    interrupt_ids: string[];
    checkpoint_id: string;
    notes: string[];
  }>;
  checkpoints: Array<{
    checkpoint_id: string;
    node_id: string;
    branch_id: string;
    graph_thread_id: string;
    state_sha256: string;
    resume_modes: string[];
    created_at: string;
    state_snapshot?: NetSecAgentGlobalState | null;
  }>;
  pending_interrupts: Array<Record<string, unknown>>;
  notes: string[];
}

export interface EngagementAgentFrameworkStateResponse {
  schema_version: string;
  engagement_id: string;
  global_state: NetSecAgentGlobalState;
  source_event_ids: string[];
  source_sha256: string;
  metrics: Record<string, string | number | boolean>;
  warnings: string[];
  derived_at: string;
}

export interface EngagementAgentGraphRunHistoryRecord {
  run_id: string;
  event_id: string;
  backend: string;
  status: string;
  dry_run: boolean;
  graph_runtime_mode?: string;
  graph_runtime_trace?: Record<string, unknown>;
  source_sha256: string;
  initial_state_sha256: string;
  final_state_sha256: string;
  current_node: string;
  current_phase: string;
  next_action: string;
  checkpoint_ids: string[];
  pending_interrupt_ids: string[];
  node_run_count: number;
  checkpoint_count: number;
  created_at: string;
  actor: string;
  reason: string;
  state_summary: Record<string, unknown>;
  final_state?: NetSecAgentGlobalState | null;
}

export interface EngagementAgentGraphRunHistoryResponse {
  schema_version: string;
  engagement_id: string;
  runs: EngagementAgentGraphRunHistoryRecord[];
  latest_run?: EngagementAgentGraphRunHistoryRecord | null;
  metrics: Record<string, string | number | boolean>;
}

export interface HostStageMaterializationSummary {
    schema_version: "netsec.host_stage_materialization/1";
    run_id: string;
    created_task_ids: string[];
    reused_task_ids: string[];
    agent_context_file: string;
    host_stage_context_file: string;
    agent_context_fingerprint: string;
    node_task_count: number;
}

export interface EngagementAgentGraphRunResponse {
  schema_version: string;
  engagement_id: string;
  state: EngagementAgentFrameworkStateResponse;
  graph_run: AgentGraphRunResponse;
  event: AgentEvent;
  host_stage_materializations: HostStageMaterializationSummary[];
}

export interface ConformanceCapability {
  capability_id: string;
  title: string;
  expected: string;
  implemented_as: string;
  status: string;
  evidence: string[];
  gaps: string[];
  next_actions: string[];
  source_refs: string[];
  critical: boolean;
}

/**
 * The console's obligation view (C26/C52).  It is a *projection* of the run's ledger:
 * one row per obligation (unit x class) with its terminal state and its named gap, plus
 * the counts.  The page renders this and nothing else about "what the run is working on".
 */
export interface ObligationRow {
  obligation_id: string;
  domain: string;
  unit_kind: string;
  unit_id: string;
  method?: string;
  location?: string;
  name?: string;
  class: string;
  status: string;
  terminal: boolean;
  evidence_refs: string[];
  evidence_ref_count: number;
  missing: string[];
  reason?: string;
  origin?: string;
  created_from?: string;
  /** Provenance the ledger keeps on every row: which lead or batch decided it. */
  hypothesis_id?: string;
  selection_id?: string;
  decided_by?: string;
  risk_level?: string;
}

export interface ObligationGap {
  obligation_id: string;
  missing: string;
}

export interface ObligationProjection {
  schema_version: string;
  engagement_id: string;
  generated_at: string;
  event_count: number;
  summary: Record<string, string | number | boolean | Record<string, number>>;
  /** The mapping layer's own deliverable (C41): readings, risk grading, ranked targets. */
  recon: Record<string, unknown>;
  obligations: ObligationRow[];
  gaps: ObligationGap[];
}

export interface ConformanceReportResponse {
  schema_version: string;
  engagement_id: string;
  generated_at: string;
  overall_status: string;
  alignment_score: number;
  summary: string;
  capabilities: ConformanceCapability[];
  top_gaps: string[];
  maintenance_notes: string[];
  metrics: Record<string, string | number | boolean>;
}

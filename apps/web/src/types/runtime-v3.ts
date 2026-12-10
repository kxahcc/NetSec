export interface RuntimeV3RunSummary {
  run_id: string;
  task_id: string;
  objective: string;
  task_type: string;
  status: "planned" | "running" | "paused" | "succeeded" | "partial" | "failed" | "cancelled";
  terminal_reason: string | null;
  turn_count: number;
  observation_count: number;
  evidence_count: number;
  provider_identity?: string;
  model_identity?: string;
  model_calls?: number;
  prompt_tokens?: number;
  cached_prompt_tokens?: number;
  uncached_prompt_tokens?: number;
  completion_tokens?: number;
  cache_hit_rate?: number;
  estimated_cost_usd?: number;
  contract_failure_count?: number;
  duplicate_action_count?: number;
  report_status: "not_started" | "pending" | "final" | "failed";
  revision: number;
}

export interface RuntimeV3TimelineEvent {
  sequence: number;
  event_type: string;
  occurred_at: string;
  actor: string;
  summary: string;
  observation_id: string;
  action_id: string;
  evidence_id: string;
}

export interface RuntimeV3Action {
  action_id: string;
  sequence: number;
  kind: string;
  status: "accepted" | "rejected";
  summary: string;
  occurred_at: string;
}

export interface RuntimeV3Observation {
  observation_id: string;
  sequence: number;
  kind: string;
  status: string;
  summary: string;
  target: string;
  trust_level: string;
  occurred_at: string;
}

export interface RuntimeV3Evidence {
  evidence_id: string;
  observation_id: string;
  kind: string;
  summary: string;
  target: string;
  artifact_id: string;
  observed_at: string;
}

export interface RuntimeV3Artifact {
  artifact_id: string;
  media_type: string;
  size: number;
  sha256: string;
  summary: string;
  download_uri: string;
}

export interface RuntimeV3Report {
  report_id: string;
  status: "not_started" | "pending" | "final" | "failed";
  markdown: string;
  provenance_ids: string[];
  generated_at: string | null;
}

export interface RuntimeV3RunViewModel {
  summary: RuntimeV3RunSummary;
  timeline: RuntimeV3TimelineEvent[];
  actions: RuntimeV3Action[];
  observations: RuntimeV3Observation[];
  evidence: RuntimeV3Evidence[];
  artifacts: RuntimeV3Artifact[];
  report: RuntimeV3Report;
}

export interface RuntimeV3CompatibilityView {
  schema_version: "netsec.runtime_v3_compat/1";
  run_id: string;
  status: RuntimeV3RunSummary["status"];
  summary: RuntimeV3RunSummary;
  timeline: RuntimeV3TimelineEvent[];
  evidence: RuntimeV3Evidence[];
  artifacts: RuntimeV3Artifact[];
  report: RuntimeV3Report;
}

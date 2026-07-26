/** knowledge-skills API contracts. Generated once by scripts/split-types.mjs; maintain this domain directly. */
import type { AgentEvent } from "./host-reports";
export interface KnowledgeSource {
  schema_version: string;
  source_id: string;
  title: string;
  source_type: string;
  status: string;
  trust_level: string;
  uri?: string | null;
  version: string;
  summary: string;
  tags: string[];
  path?: string | null;
}

export interface KnowledgeSearchHit {
  source: KnowledgeSource;
  chunk: {
    chunk_id: string;
    title: string;
    text: string;
  };
  score: number;
  reasons: string[];
  citation: {
    source_id: string;
    chunk_id: string;
    title: string;
    uri?: string | null;
    version: string;
    trust_level: string;
    ttl_state: string;
    usage_policy: string;
  };
}

export interface KnowledgeSearchResponse {
  query: {
    query: string;
  };
  hits: KnowledgeSearchHit[];
}

export interface KnowledgeCatalogEntry {
  source: KnowledgeSource;
  chunk_count: number;
  markdown_path: string;
  managed: boolean;
  index_snapshot_path?: string | null;
  reindexed_at?: string | null;
}

export interface KnowledgeCatalogResponse {
  entries: KnowledgeCatalogEntry[];
}

export interface KnowledgeCatalogMutationResponse {
  entry: KnowledgeCatalogEntry;
}

export interface KnowledgeSourceVersionRecord {
  version_id: string;
  source_id: string;
  source_version: string;
  status: string;
  title: string;
  content_sha256: string;
  markdown_sha256: string;
  markdown_path: string;
  is_current: boolean;
  managed: boolean;
  archived_at?: string | null;
  updated_at?: string | null;
}

export interface KnowledgeSourceVersionListResponse {
  source_id: string;
  versions: KnowledgeSourceVersionRecord[];
}

export interface KnowledgeSourceDiffResponse {
  source_id: string;
  left: KnowledgeSourceVersionRecord;
  right: KnowledgeSourceVersionRecord;
  unified_diff: string;
  changed: boolean;
}

export interface KnowledgeOnlineSearchResult {
  result_id: string;
  provider: string;
  query: string;
  rank: number;
  title: string;
  url: string;
  snippet: string;
  retrieved_at: string;
  ttl_seconds: number;
  content_sha256: string;
  source_id: string;
  body_markdown: string;
  metadata: Record<string, string | number | boolean>;
}

export interface EngagementKnowledgeOnlineSearchResponse {
  engagement_id: string;
  search: {
    schema_version: string;
    provider: string;
    query: string;
    fetched_at: string;
    results: KnowledgeOnlineSearchResult[];
    warnings: string[];
    metrics: Record<string, string | number | boolean>;
  };
  imported_entries: KnowledgeCatalogEntry[];
  event?: AgentEvent | null;
  metrics: Record<string, string | number | boolean>;
}

export interface KnowledgeIndexRunRecord {
  index_id: string;
  backend: string;
  embedding_provider?: string | null;
  embedding_model?: string | null;
  source_count: number;
  chunk_count: number;
  embedding_count: number;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface KnowledgeIndexRunListResponse {
  index_runs: KnowledgeIndexRunRecord[];
}

export interface SkillSummary {
  name: string;
  version: string;
  kind: "plugin" | "experience";
  status: string;
  enabled: boolean;
  title?: string | null;
  description: string;
  summary: string;
  risk: string;
  applies_to: Record<string, unknown>;
  tags: string[];
  allowed_tools: string[];
  source: "local_directory" | "distilled_experience";
  path?: string | null;
}

export interface SkillDetailResponse {
  skill: SkillSummary;
  body: string;
  resource_uri: string;
  resources: SkillResourceSummary[];
  metadata: Record<string, unknown>;
}

export interface SkillResourceSummary {
  path: string;
  kind: "reference" | "script" | "asset" | "agent_metadata" | "file";
  mime_type: string;
  byte_count: number;
  loadable: boolean;
  resource_uri: string;
}

export interface SkillResourceContentResponse {
  skill_name: string;
  resource: SkillResourceSummary;
  content: string;
  truncated: boolean;
}

export interface SkillRecommendation {
  skill: SkillSummary;
  score: number;
  ranking_score: number;
  reasons: string[];
  learning_sample_count: number;
  learning_success_rate: number;
  learning_evidence_acceptance_rate: number;
  learning_failure_categories: Record<string, number>;
}

export interface SkillDraftSummary extends SkillSummary {
  ready_for_review: boolean;
  checks: Array<{
    check_id: string;
    passed: boolean;
    severity: string;
    detail: string;
  }>;
  duplicate_candidates: string[];
  redacted_targets: string[];
  manifest_path?: string | null;
}

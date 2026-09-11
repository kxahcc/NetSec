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
  information_source?: "knowledge";
  source: KnowledgeSource;
  chunk: {
    chunk_id: string;
    title: string;
    text: string;
    text_sha256?: string;
    ordinal?: number;
    metadata?: Record<string, unknown>;
  };
  score: number;
  reasons: string[];
  citation: {
    source_id: string;
    chunk_id: string;
    title: string;
    uri?: string | null;
    version: string;
    content_sha256?: string;
    text_sha256?: string;
    trust_level: string;
    ttl_state: string;
    usage_policy: string;
  };
  ranking?: {
    rank: number;
    rrf_score: number;
    channel_ranks: Record<string, number>;
    rerank_score?: number | null;
  } | null;
  context_chunks?: Array<{
    relation: string;
    chunk: { chunk_id: string; title: string; text: string };
  }>;
}

export interface KnowledgeSearchResponse {
  query: {
    query: string;
    query_variants?: string[];
    rewrite_reason?: string;
    rewrite_model?: string;
    rewrite_prompt_version?: string;
    rewrite_confidence?: number;
  };
  hits: KnowledgeSearchHit[];
  retrieval: {
    strategy: string;
    fusion: string;
    reranker: string;
    channels: string[];
    candidate_counts: Record<string, number>;
    graph_enabled: boolean;
    vector_backend: string;
    query_rewrite: Record<string, unknown>;
    context_expansion: Record<string, number>;
    notes: string[];
  };
}

export interface KnowledgeQueryRequest {
  query: string;
  rewrite_mode: "auto" | "always" | "never";
  include_untrusted: boolean;
  include_expired: boolean;
  max_results: number;
  context_token_budget: number;
}

export interface KnowledgeRelevantChunkRef {
  source_id: string;
  chunk_id: string;
  version?: string | null;
}

export interface KnowledgeGoldenQueryCase {
  query_id: string;
  query: KnowledgeQueryRequest;
  relevant_chunks: KnowledgeRelevantChunkRef[];
}

export interface KnowledgeRetrievalCaseResult {
  query_id: string;
  retrieved_chunks: KnowledgeRelevantChunkRef[];
  relevant_retrieved: number;
  reciprocal_rank: number;
  citation_correctness: number;
  context_tokens: number;
  latency_ms: number;
}

export interface KnowledgeRetrievalEvaluationRecord {
  evaluation_id: string;
  dataset_id: string;
  query_count: number;
  k_values: number[];
  recall_at_k: Record<string, number>;
  ndcg_at_k: Record<string, number>;
  mrr: number;
  citation_correctness: number;
  average_context_tokens: number;
  latency_ms: Record<string, number>;
  cases: KnowledgeRetrievalCaseResult[];
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface KnowledgeRetrievalEvaluationListResponse {
  evaluations: KnowledgeRetrievalEvaluationRecord[];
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

export type KnowledgeDocumentStatus =
  | "uploaded"
  | "extracting"
  | "indexing"
  | "draft"
  | "active"
  | "degraded"
  | "disabled"
  | "superseded"
  | "failed";

export interface KnowledgeDocumentVersionRecord {
  document_id: string;
  version: number;
  status: KnowledgeDocumentStatus;
  index_status: string;
  original_filename: string;
  content_type: string;
  byte_size: number;
  object_uri: string;
  object_sha256: string;
  source_id?: string | null;
  source_version?: string | null;
  extracted_markdown_path?: string | null;
  extracted_markdown_uri?: string | null;
  extracted_text_sha256?: string | null;
  parser?: string | null;
  parser_version?: string | null;
  page_count: number;
  chunk_count: number;
  warnings: string[];
  replication: Record<string, Record<string, unknown>>;
  error_message?: string | null;
  metadata: Record<string, unknown>;
  published_at?: string | null;
  superseded_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeDocumentRecord {
  document_id: string;
  source_id: string;
  title: string;
  status: KnowledgeDocumentStatus;
  active_version?: number | null;
  latest_version: number;
  source_type: string;
  trust_level: string;
  tags: string[];
  metadata: Record<string, unknown>;
  latest: KnowledgeDocumentVersionRecord;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeDocumentListResponse {
  documents: KnowledgeDocumentRecord[];
}

export interface KnowledgeDocumentDetailResponse {
  document: KnowledgeDocumentRecord;
  versions: KnowledgeDocumentVersionRecord[];
  jobs: KnowledgeIngestionJobRecord[];
}

export interface KnowledgeIngestionJobRecord {
  job_id: string;
  document_id: string;
  version: number;
  stage: string;
  status: string;
  attempts: number;
  error_type?: string | null;
  error_message?: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
}

export interface KnowledgeDocumentPreviewResponse {
  document_id: string;
  version: number;
  markdown: string;
  parser?: string | null;
  warnings: string[];
}

export interface KnowledgeDocumentMutationResponse {
  document: KnowledgeDocumentRecord;
  version: KnowledgeDocumentVersionRecord;
  job: {
    job_id: string;
    stage: string;
    status: string;
    attempts: number;
    error_type?: string | null;
    error_message?: string | null;
  };
  reindex?: {
    index_id?: string | null;
    source_count: number;
    chunk_count: number;
    replication: Record<string, Record<string, unknown>>;
  } | null;
}

export interface KnowledgeDocumentRefreshResponse {
  outcome: "updated" | "not_modified";
  document: KnowledgeDocumentRecord;
}

export interface KnowledgeCatalogOrphanRecord {
  source_id: string;
  title: string;
  status: string;
  source_type: string;
  trust_level: string;
  chunk_count: number;
  conversion_mode: "raw_object" | "markdown_snapshot";
  original_object_available: boolean;
}

export interface KnowledgeCatalogReconciliationResponse {
  orphan_sources: KnowledgeCatalogOrphanRecord[];
  document_source_ids: string[];
  generated_at: string;
}

export interface KnowledgeDocumentVersionCleanupResponse {
  document: KnowledgeDocumentRecord;
  removed_version: number;
  retained_object_uris: string[];
}

export interface KnowledgeDocumentPurgeResponse {
  document_id: string;
  source_id: string;
  retained_object_uris: string[];
  reindex?: KnowledgeDocumentMutationResponse["reindex"];
  replica_cleanup_pending: boolean;
}

export interface KnowledgeObjectGarbageCandidate {
  uri: string;
  namespace: string;
  sha256: string;
  byte_size: number;
  last_modified: string;
}

export interface KnowledgeObjectGarbageCollectionPreview {
  scanned_object_count: number;
  referenced_object_count: number;
  candidate_count: number;
  candidate_bytes: number;
  minimum_age_seconds: number;
  candidates: KnowledgeObjectGarbageCandidate[];
  generated_at: string;
}

export interface KnowledgeObjectGarbageCollectionResponse {
  deleted_object_uris: string[];
  deleted_bytes: number;
  skipped_object_uris: string[];
  preview: KnowledgeObjectGarbageCollectionPreview;
}

export interface KnowledgeGraphViewResponse {
  nodes: Array<{
    node_id: string;
    node_type: string;
    name: string;
    aliases: string[];
    source_count: number;
    metadata: Record<string, unknown>;
  }>;
  edges: Array<{
    edge_id: string;
    source_node_id: string;
    target_node_id: string;
    predicate: string;
    confidence: number;
    source_id: string;
    version: string;
    chunk_id?: string | null;
    provenance: Record<string, unknown>;
  }>;
  generation_id?: string | null;
  truncated: boolean;
  metadata: Record<string, unknown>;
}

export type KnowledgeGraphCandidateStatus = "candidate" | "confirmed" | "rejected";

export interface KnowledgeGraphCandidateRecord {
  candidate_id: string;
  source_id: string;
  version: string;
  chunk_id: string;
  candidate_kind: "entity" | "relation";
  status: KnowledgeGraphCandidateStatus;
  confidence: number;
  model: string;
  prompt_version: string;
  ontology_version: string;
  payload: Record<string, unknown>;
  validation_errors: string[];
  review: Record<string, unknown>;
}

export interface KnowledgeGraphCandidateListResponse {
  candidates: KnowledgeGraphCandidateRecord[];
  counts: Record<string, number>;
}

export interface KnowledgeGraphCandidateReviewResponse {
  candidate: KnowledgeGraphCandidateRecord;
  reindex: {
    index_id?: string | null;
    source_count: number;
    chunk_count: number;
    replication: Record<string, Record<string, unknown>>;
  } | null;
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

export interface SkillRecommendationEntry {
  name: string;
  description: string;
  reason: string;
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
  qualification_kind: "stage_candidate" | "complete_target_experience";
  qualification_status: "blocked" | "eligible";
  qualification_reasons: string[];
  covered_asset_count: number;
  target_asset_count: number;
  evidence_lineage_count: number;
  report_lineage_count: number;
  terminal_run_ids: string[];
}

import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "./api";
import { Badge, Empty, LanguageSelector, Panel } from "./components/ui";
import { defaultIntakeMessage, defaultUrlExampleMessage, useI18n } from "./i18n";
import { AssetGraphViz, FlowRibbon } from "./visuals";
import type {
  AgentEvent,
  AgentContextResponse,
  AgentProposalEvaluationResponse,
  AgentRuntimeMutationResponse,
  AgentRuntimeLeaseSweepRequest,
  AgentRuntimeLeaseSweepResponse,
  AgentToolCapabilityCatalog,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  AgentRuntimeTaskExecutionEnvelopeResponse,
  AgentToolLoopHistoryResponse,
  AgentRuntimeTaskCreateRequest,
  AgentRuntimeDispatchLoopRequest,
  AgentRuntimeDispatchLoopResponse,
  AgentRuntimeDispatchDecision,
  AgentRuntimeDispatchJobListResponse,
  AgentRuntimeDispatchJobRecord,
  AgentRuntimeWorkerPoolStatusResponse,
  AgentRuntimeWorkerPoolTickResponse,
  AgentRuntimeWorkerPoolUpdateRequest,
  AgentRuntimeWorkerPoolUpdateResponse,
  AgentRuntimeWorkerPoolRunnerListResponse,
  AgentRuntimeWorkerPoolRunnerRecord,
  WorkerPoolServicePreflightSummary,
  WorkerPoolServicePreflightRequest,
  AgentRuntimeDispatchRequest,
  AgentRuntimeDispatchResponse,
  AgentRuntimeTaskHeartbeatRequest,
  AgentRuntimeTaskClaimRequest,
  AgentRuntimeTaskClaimResponse,
  AgentRuntimeTaskCancelRequest,
  AgentRuntimeTaskLeaseRequest,
  AgentRuntimePlanRequest,
  AgentRuntimePlanResponse,
  AgentRuntimeSchedulerTickRequest,
  AgentRuntimeSchedulerTickResponse,
  AgentRuntimeTaskReleaseRequest,
  AgentRuntimeTaskRetryRequest,
  AgentRuntimeTaskUpdateRequest,
  AgentRuntimeSessionControlRequest,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSessionMutationResponse,
  AgentRuntimeWorkerReportRequest,
  AgentRuntimeWorkerReportResponse,
  AgentActionCandidate,
  AgentActionCandidateListResponse,
  AgentActionRetryPreviewResponse,
  AgentActionRetryResponse,
  AgentFrameworkOverviewResponse,
  EngagementAgentFrameworkStateResponse,
  EngagementAgentGraphRunHistoryRecord,
  EngagementAgentGraphRunHistoryResponse,
  EngagementAgentGraphRunResponse,
  Asset,
  AssetGraphResponse,
  CandidateFinding,
  ConformanceReportResponse,
  ConversationMemoryQuery,
  ConversationMemoryItem,
  ConversationMemoryMutationResponse,
  ConversationMemorySnapshot,
  EngagementResponse,
  EngagementSummary,
  EventListResponse,
  EvidenceReference,
  FlowEvalResponse,
  FlowStateResponse,
  HealthStatus,
  HandoffPreviewResponse,
  HostRunEvidenceSyncResponse,
  HostRunEvidenceSyncListResponse,
  HostEvidenceArtifactSummary,
  HostRunCancelResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostRunResumeResponse,
  HostStageFrameworkStateResponse,
  HostStageMaterializeResponse,
  HostStageRunResponse,
  KnowledgeCatalogEntry,
  KnowledgeCatalogMutationResponse,
  EngagementKnowledgeOnlineSearchResponse,
  KnowledgeIndexRunRecord,
  KnowledgeIndexRunListResponse,
  KnowledgeSearchHit,
  KnowledgeSearchResponse,
  KnowledgeSourceDiffResponse,
  KnowledgeSourceVersionRecord,
  KnowledgeSourceVersionListResponse,
  LayeredQuotas,
  ModelAgentRole,
  ModelProviderCapabilityCatalog,
  ModelProviderCheckResponse,
  ModelProviderStatus,
  ModelProviderStatusResponse,
  ModelProviderRoute,
  ModelRoleProfileStatusResponse,
  ModelRoleProfileUpdateRequest,
  MCPConnectorConfigResponse,
  MCPConnectorMutationResponse,
  MCPConnectorProbeResponse,
  MCPConnectorStatus,
  MCPConnectorUpdateRequest,
  MCPDiscoveredToolSchema,
  MCPExternalToolCallResponse,
  MCPToolSchemaImportRequest,
  MCPToolSchemaMutationResponse,
  MCPToolSchemaReviewRequest,
  MCPToolSchemaStatus,
  OperatorIntakeCommitResponse,
  OperatorIntakeHistoryResponse,
  OperatorIntakePlan,
  QuotaAdjustmentResponse,
  QuotaStateResponse,
  ReadinessResponse,
  ReportResponse,
  RoleModelProviderStatus,
  SkillDraftSummary,
  SkillDiffResponse,
  SkillEvaluationListResponse,
  SkillEvaluationRecord,
  SkillEvaluationResponse,
  SkillExportResponse,
  SkillLifecycleMutationResponse,
  SkillRecommendation,
  SkillSummary,
  SkillVersionListResponse,
  SkillVersionRecord,
  ToolAvailability,
  ToolResourceReadResponse,
  WebAssessmentResponse,
  WebSurfaceProbeResponse,
} from "./types";

const STORAGE_KEY = "netsec.v2.currentEngagementId";
const RISK_MODES = ["safe_recon", "standard_verify", "rce_confirm", "crash_confirm", "full_lab"];
const AUTONOMY_MODES = ["auto", "bounded_exploration", "balanced_verification", "lab_expansive", "operator_gated"];
const CLAIM_LEVELS = ["none", "candidate", "attempted", "vulnerability", "rce", "command_primitive", "l4", "l5"];
const KNOWLEDGE_STATUSES = ["active", "draft", "disabled", "deprecated", "rejected"];
const ONLINE_SEARCH_PROVIDERS = ["duckduckgo_html", "searxng", "tavily"];
const SKILL_STATUSES = ["approved", "draft", "deprecated", "rejected"];
const SKILL_SUCCESS_LEVELS = ["stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"];
const MCP_AGENT_ROLES = ["supervisor", "web_asset_intelligence", "host_pentest"];
const MCP_SCHEMA_REVIEW_STATUSES = ["not_started", "pending", "approved", "rejected"];
const MODEL_AGENT_ROLES: ModelAgentRole[] = [
  "supervisor",
  "web_asset_intelligence",
  "host_pentest",
  "knowledge",
  "skill_distiller",
  "evidence_judge",
];

const RUNTIME_WORKER_KINDS = [
  "supervisor",
  "passive_recon",
  "dns_ownership",
  "web_surface",
  "technology_waf",
  "safe_validation",
  "host_handoff",
  "host_pentest",
  "knowledge_retriever",
  "skill_loader",
  "skill_distiller",
  "evidence_judge",
];

const RUNTIME_TASK_STATUSES = [
  "planned",
  "ready",
  "running",
  "waiting_user",
  "blocked",
  "deferred",
  "completed",
  "failed",
  "cancelled",
];

const TERMINAL_HOST_RUN_STATUSES = new Set(["succeeded", "failed", "cancelled"]);

function isDirectHostAsset(asset: Asset): boolean {
  return asset.asset_type === "ip" || asset.asset_type === "service";
}

const ROLE_LABELS: Record<ModelAgentRole, string> = {
  supervisor: "Supervisor",
  web_asset_intelligence: "Web Asset Agent",
  host_pentest: "Host Pentest Agent",
  knowledge: "Knowledge",
  skill_distiller: "Skill Distiller",
  evidence_judge: "Evidence Judge",
};

const QUOTA_KEYS: Array<keyof LayeredQuotas> = [
  "passive_candidates",
  "dns_verification",
  "http_probe",
  "port_scan",
  "deep_test_targets",
];

const QUOTA_LABELS: Record<keyof LayeredQuotas, string> = {
  passive_candidates: "Passive candidates",
  dns_verification: "DNS verification",
  http_probe: "HTTP probes",
  port_scan: "Port scans",
  deep_test_targets: "Deep-test targets",
};

const DEFAULT_QUOTAS: LayeredQuotas = {
  passive_candidates: 10000,
  dns_verification: 5000,
  http_probe: 500,
  port_scan: 100,
  deep_test_targets: 5,
};
const DEFAULT_QUOTA_REASON_ZH = "用户复核后调整当前运行配额。";
const DEFAULT_QUOTA_REASON_EN = "Adjust active runtime quotas after operator review.";

function readStoredEngagementId(): string {
  if (typeof window === "undefined") {
    return "";
  }
  return window.localStorage.getItem(STORAGE_KEY) || "";
}

function csv(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function splitListText(value: string): string[] {
  return value
    .split(/[\n,;]+/g)
    .map((item) => item.trim())
    .filter(Boolean);
}

function compact(value: unknown, maxLength = 120): string {
  const text = String(value ?? "-");
  return text.length > maxLength ? `${text.slice(0, maxLength - 3)}...` : text;
}

function numberValue(value: unknown, fallback = 0): number {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  }
  return fallback;
}

function tokenText(value: unknown): string {
  const number = numberValue(value, -1);
  return number >= 0 ? number.toLocaleString() : "-";
}

function blankToNull(value: string): string | null {
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

function optionalInt(value: string): number | null {
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed) || String(parsed) !== trimmed) {
    throw new Error(`Expected an integer value, got ${trimmed}.`);
  }
  return parsed;
}

function quotaFormFrom(quotas: LayeredQuotas): Record<keyof LayeredQuotas, string> {
  return Object.fromEntries(QUOTA_KEYS.map((key) => [key, String(quotas[key] ?? 0)])) as Record<keyof LayeredQuotas, string>;
}

function quotaPayloadFrom(form: Record<keyof LayeredQuotas, string>): LayeredQuotas {
  return Object.fromEntries(QUOTA_KEYS.map((key) => [key, optionalInt(form[key]) ?? 0])) as unknown as LayeredQuotas;
}

function optionalFloat(value: string): number | null {
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  const parsed = Number.parseFloat(trimmed);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Expected a number value, got ${trimmed}.`);
  }
  return parsed;
}

function parseFallbackRoutes(value: string): ModelProviderRoute[] {
  const trimmed = value.trim();
  if (!trimmed) {
    return [];
  }
  const parsed = JSON.parse(trimmed) as unknown;
  if (!Array.isArray(parsed)) {
    throw new Error("Fallback chain must be a JSON array.");
  }
  return parsed.map((item, index) => {
    const route = objectValue(item);
    if (!route || !route.provider || !route.model) {
      throw new Error(`Fallback route ${index + 1} must include provider and model.`);
    }
    return {
      provider: String(route.provider),
      backend: typeof route.backend === "string" && route.backend.trim() ? route.backend : "auto",
      model: String(route.model),
      base_url: typeof route.base_url === "string" && route.base_url.trim() ? route.base_url : null,
      api_path: typeof route.api_path === "string" && route.api_path.trim() ? route.api_path : null,
      auth_env: typeof route.auth_env === "string" && route.auth_env.trim() ? route.auth_env : null,
      label: typeof route.label === "string" ? route.label : "",
      reason: typeof route.reason === "string" ? route.reason : "",
    };
  });
}

function parseStringArrayJson(value: string, label: string): string[] {
  const trimmed = value.trim();
  if (!trimmed) {
    return [];
  }
  const parsed = JSON.parse(trimmed) as unknown;
  if (!Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON array.`);
  }
  return parsed.map((item, index) => {
    const text = String(item).trim();
    if (!text) {
      throw new Error(`${label} item ${index + 1} is empty.`);
    }
    return text;
  });
}

function parseJsonObject(value: string, label: string): Record<string, unknown> {
  const trimmed = value.trim();
  if (!trimmed) {
    return {};
  }
  const parsed = JSON.parse(trimmed) as unknown;
  const record = objectValue(parsed);
  if (!record) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return record;
}

function exampleArgumentsFromJsonSchema(schema: Record<string, unknown>): string {
  const properties = objectValue(schema.properties);
  if (!properties || !Object.keys(properties).length) {
    return "{}";
  }
  const required = Array.isArray(schema.required) ? schema.required.map((item) => String(item)) : [];
  const example: Record<string, unknown> = {};
  for (const [key, rawSpec] of Object.entries(properties)) {
    const spec = objectValue(rawSpec) || {};
    const type = String(spec.type || "");
    if (type === "integer" || type === "number") {
      example[key] = 0;
    } else if (type === "boolean") {
      example[key] = false;
    } else if (type === "array") {
      example[key] = [];
    } else if (type === "object") {
      example[key] = {};
    } else {
      example[key] = required.includes(key) ? `<${key}>` : "";
    }
  }
  return JSON.stringify(example, null, 2);
}

function parseNumberRecord(value: string): Record<string, number> {
  const trimmed = value.trim();
  if (!trimmed) {
    return {};
  }
  const parsed = JSON.parse(trimmed) as unknown;
  const record = objectValue(parsed);
  if (!record) {
    throw new Error("Expected a JSON object with numeric values.");
  }
  return Object.fromEntries(
    Object.entries(record)
      .filter(([key]) => key.trim())
      .map(([key, item]) => {
        const number = numberValue(item, Number.NaN);
        if (!Number.isFinite(number)) {
          throw new Error(`Expected numeric limit for ${key}.`);
        }
        return [key, number];
      }),
  );
}
function parseScalarRecord(value: string): Record<string, number | string | boolean> {
  const trimmed = value.trim();
  if (!trimmed) {
    return {};
  }
  const parsed = JSON.parse(trimmed) as unknown;
  const record = objectValue(parsed);
  if (!record) {
    throw new Error("Expected a JSON object.");
  }
  return Object.fromEntries(
    Object.entries(record)
      .filter(([key]) => key.trim())
      .map(([key, item]) => {
        if (typeof item === "number" || typeof item === "string" || typeof item === "boolean") {
          return [key, item];
        }
        throw new Error(`Expected scalar metric for ${key}.`);
      }),
  );
}

function targetLabel(binding: Record<string, string | number | null> = {}): string {
  return String(binding.url || binding.domain || binding.ip || binding.service || binding.run_id || "-");
}

function hostRunTargetLabel(run?: HostRunRecord | null): string {
  const target = run?.handoff?.target;
  return String(target?.host || target?.ip || target?.url || target?.service || target?.asset_id || "-");
}

function memoryNames(rows: Array<Record<string, unknown>> = []): string {
  return rows
    .map((row) => String(row.name || row.skill_name || row.source_id || row.title || ""))
    .filter(Boolean)
    .join(", ");
}

function objectValue(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function parseStreamJson(value: unknown): Record<string, unknown> | null {
  try {
    return objectValue(JSON.parse(String(value || "{}")));
  } catch {
    return null;
  }
}

function stringArrayValue(value: unknown, limit = 8): string[] {
  return Array.isArray(value) ? value.map((item) => String(item)).filter(Boolean).slice(0, limit) : [];
}

function objectArrayValue(value: unknown, limit = 8): Array<Record<string, unknown>> {
  return Array.isArray(value)
    ? value.filter((item): item is Record<string, unknown> => Boolean(objectValue(item))).slice(0, limit)
    : [];
}

function latestRecapHeadline(recovery: HostRunRecoveryResponse | null): string {
  const latest = objectValue(recovery?.latest_recap);
  const recap = objectValue(latest?.recap);
  return String(recap?.headline || latest?.headline || "");
}

function evidenceStageCounts(rows: EvidenceReference[]): Record<string, number> {
  return rows.reduce<Record<string, number>>((counts, row) => {
    const stage = String(row.stage || "unknown");
    counts[stage] = (counts[stage] || 0) + 1;
    return counts;
  }, {});
}

function mergeEvents(existing: AgentEvent[], incoming: AgentEvent[]): AgentEvent[] {
  const byId = new Map<string, AgentEvent>();
  for (const event of [...existing, ...incoming]) {
    byId.set(event.event_id, event);
  }
  return [...byId.values()].sort((left, right) => {
    const byTime = new Date(left.created_at).getTime() - new Date(right.created_at).getTime();
    return byTime || left.event_id.localeCompare(right.event_id);
  });
}

function artifactKindCounts(rows: HostEvidenceArtifactSummary[] = []): Record<string, number> {
  return rows.reduce<Record<string, number>>((counts, row) => {
    const kind = String(row.kind || "artifact");
    counts[kind] = (counts[kind] || 0) + 1;
    return counts;
  }, {});
}

function llmBudgetTone(status?: string): string {
  if (status === "within_budget" || status === "unbounded") return "ok";
  if (status === "near_limit") return "warn";
  if (status === "exhausted") return "danger";
  return "neutral";
}

function llmRouteLabel(route?: Record<string, unknown> | null): string {
  if (!route) return "-";
  const provider = String(route.provider || "");
  const backend = String(route.backend || "");
  const model = String(route.model || "");
  const label = String(route.label || "route");
  return provider || model ? `${label}: ${backend ? `${backend} · ` : ""}${provider}/${model}` : label || "-";
}

function readinessTone(status?: string): string {
  if (status === "ok") return "ok";
  if (status === "blocked") return "danger";
  if (status === "warn" || status === "pending") return "warn";
  return "neutral";
}

function roleProfileTone(profile?: RoleModelProviderStatus | null): string {
  if (!profile) return "neutral";
  if (profile.configured) return "ok";
  if (profile.fallback_configured_count > 0) return "warn";
  return "danger";
}

function mcpConnectorTone(connector?: MCPConnectorStatus | null): string {
  if (!connector) return "neutral";
  if (connector.availability === "configured") return "ok";
  if (connector.availability === "invalid") return "danger";
  if (connector.enabled) return "warn";
  return "neutral";
}

function mcpToolSchemaTone(schema?: MCPToolSchemaStatus | null): string {
  if (!schema) return "neutral";
  if (schema.availability === "approved") return "ok";
  if (schema.availability === "blocked" || schema.availability === "rejected") return "danger";
  return "warn";
}

function mcpProbeTone(status?: string): string {
  if (status === "ok") return "ok";
  if (status === "blocked") return "danger";
  if (status === "failed") return "warn";
  if (status === "imported_pending_review") return "ok";
  if (status === "new" || status === "existing_changed") return "warn";
  if (status === "invalid") return "danger";
  return "neutral";
}

function mcpExternalCallTone(status?: string): string {
  if (status === "called") return "ok";
  if (status === "dry_run") return "ready";
  if (status === "blocked") return "danger";
  if (status === "failed") return "warn";
  return "neutral";
}

function actionStatusTone(status?: string): string {
  if (status === "ready_for_retry" || status === "completed") return "ok";
  if (status === "awaiting_user") return "warn";
  if (status === "rejected") return "danger";
  return "neutral";
}

function runtimeTaskTone(status?: string): string {
  if (status === "running" || status === "completed" || status === "ready") return "ok";
  if (status === "waiting_user" || status === "planned" || status === "deferred") return "warn";
  if (status === "blocked") return "blocked";
  if (status === "failed" || status === "cancelled") return "danger";
  return "neutral";
}

function runtimeDecisionTone(severity?: string): string {
  if (severity === "ok") return "ok";
  if (severity === "idle") return "neutral";
  if (severity === "review" || severity === "action_required") return "warn";
  if (severity === "blocked") return "danger";
  return "neutral";
}

function conformanceTone(status?: string): string {
  if (status === "aligned" || status === "met") return "ok";
  if (status === "partially_aligned" || status === "partial" || status === "needs_runtime_validation") return "warn";
  if (status === "at_risk" || status === "missing") return "danger";
  return "neutral";
}

function hostActionCheckpoint(action: AgentActionCandidate): string {
  const checkpoint = action.suggested_profile_updates?.["host_resume.checkpoint"];
  return typeof checkpoint === "string" && checkpoint.trim() ? checkpoint : "latest";
}

function runtimeActionTaskId(action: AgentActionCandidate): string {
  const taskId = action.suggested_profile_updates?.["runtime.task_id"];
  return typeof taskId === "string" && taskId.trim() ? taskId : "";
}

function runtimeTaskSummary(task?: AgentRuntimeTask | null): string {
  if (!task) {
    return "";
  }
  const metadata = objectValue(task.metadata);
  return String(metadata?.last_summary || metadata?.summary || "");
}

interface HostStageProgressSummary {
  host_stage_node: string;
  status: string;
  summary: string;
  next_action: string;
  failure_category: string;
  derivation_source: string;
  claim_boundary: string;
  service_finding_refs: string[];
  hypothesis_refs: string[];
  work_order_refs: string[];
  l3_candidate_refs: string[];
  poc_strategy_refs: string[];
  tool_result_envelope_refs: string[];
  tool_result_resource_refs: string[];
  evidence_ref_ids: string[];
  checkpoint_refs: string[];
  resume_plan_refs: string[];
  failure_attribution_refs: string[];
  repair_actions: string[];
}

function hostStageProgressSummary(value: unknown): HostStageProgressSummary | null {
  const record = objectValue(value);
  if (!record) {
    return null;
  }
  const hostStageNode = String(record.host_stage_node || "").trim();
  if (!hostStageNode) {
    return null;
  }
  return {
    host_stage_node: hostStageNode,
    status: String(record.turn_status || record.status || "").trim(),
    summary: String(record.summary || "").trim(),
    next_action: String(record.next_action || "").trim(),
    failure_category: String(record.failure_category || "").trim(),
    derivation_source: String(record.derivation_source || "").trim(),
    claim_boundary: String(record.claim_boundary || "").trim(),
    service_finding_refs: stringArrayValue(record.service_finding_refs, 8),
    hypothesis_refs: stringArrayValue(record.hypothesis_refs || record.l2_refs, 8),
    work_order_refs: stringArrayValue(record.work_order_refs || record.attack_work_order_refs, 8),
    l3_candidate_refs: stringArrayValue(record.l3_candidate_refs || record.candidate_finding_refs, 8),
    poc_strategy_refs: stringArrayValue(record.poc_strategy_refs, 8),
    tool_result_envelope_refs: stringArrayValue(record.tool_result_envelope_refs, 8),
    tool_result_resource_refs: stringArrayValue(record.tool_result_resource_refs, 8),
    evidence_ref_ids: stringArrayValue(record.evidence_ref_ids, 8),
    checkpoint_refs: stringArrayValue(record.checkpoint_refs, 8),
    resume_plan_refs: stringArrayValue(record.resume_plan_refs, 8),
    failure_attribution_refs: stringArrayValue(record.failure_attribution_refs, 8),
    repair_actions: stringArrayValue(record.repair_actions, 8),
  };
}

function json(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

async function safe<T>(promise: Promise<T>): Promise<T | null> {
  try {
    return await promise;
  } catch {
    return null;
  }
}

function RuntimeDecisionCard({ decision, compactMode = false }: { decision?: AgentRuntimeDispatchDecision | null; compactMode?: boolean }) {
  const { t } = useI18n();
  if (!decision) {
    return null;
  }
  const categories = [
    ...decision.blocker_categories.slice(0, 3),
    ...decision.deferred_lanes.slice(0, 2),
    ...decision.missing_required_tool_ids.slice(0, 2).map((tool) => `missing:${tool}`),
  ];
  return (
    <div className="callout">
      <div className="worker-report-head">
        <strong>{t("runtime.decision")}</strong>
        <div className="summary-strip">
          <Badge tone={runtimeDecisionTone(decision.severity)}>{decision.severity}</Badge>
          <span>{t("runtime.problem", { count: decision.problem_count })}</span>
          <span>{t("runtime.retry", { count: decision.auto_retry_candidate_count })}</span>
          {decision.requires_user_attention ? <Badge tone="warn">{t("runtime.needsReview")}</Badge> : null}
        </div>
      </div>
      <p className="muted">{compact(decision.summary, compactMode ? 180 : 260)}</p>
      {decision.next_action ? <p className="warning-box">{compact(decision.next_action, compactMode ? 180 : 260)}</p> : null}
      {categories.length ? (
        <div className="summary-strip">
          {categories.map((category) => (
            <Badge key={category} tone="warn">
              {compact(category, 36)}
            </Badge>
          ))}
        </div>
      ) : null}
      {!compactMode && decision.task_cues.length ? (
        <ul className="compact-list">
          {decision.task_cues.slice(0, 3).map((cue, index) => (
            <li key={`${String(cue.task_id || "cue")}-${index}`}>
              <strong>{compact(cue.worker_kind || cue.task_id || "worker", 38)}</strong>{" "}
              <Badge tone={runtimeTaskTone(String(cue.status || ""))}>{String(cue.status || "unknown")}</Badge>{" "}
              {cue.action_type ? <Badge tone="ready">{compact(cue.action_type, 38)}</Badge> : null}
              <br />
              <span className="muted">{compact(cue.next_action || cue.summary || "", 180)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

export default function App() {
  const { locale, responseLanguage, t } = useI18n();
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [modelProvider, setModelProvider] = useState<ModelProviderStatus | null>(null);
  const [modelProviderCapabilities, setModelProviderCapabilities] = useState<ModelProviderCapabilityCatalog | null>(null);
  const [modelProviderCheck, setModelProviderCheck] = useState<ModelProviderCheckResponse | null>(null);
  const [roleProfiles, setRoleProfiles] = useState<RoleModelProviderStatus[]>([]);
  const [selectedModelRole, setSelectedModelRole] = useState<ModelAgentRole>("host_pentest");
  const [mcpConnectorConfig, setMcpConnectorConfig] = useState<MCPConnectorConfigResponse | null>(null);
  const [selectedMcpConnectorId, setSelectedMcpConnectorId] = useState("");
  const [selectedMcpToolName, setSelectedMcpToolName] = useState("");
  const [currentEngagementId, setCurrentEngagementId] = useState(readStoredEngagementId);
  const [notice, setNotice] = useState(() => t("notice.ready"));
  const [knowledgeNotice, setKnowledgeNotice] = useState(() => t("notice.knowledge"));
  const [skillNotice, setSkillNotice] = useState(() => t("notice.skill"));
  const [handoffPreview, setHandoffPreview] = useState<string>(() => t("notice.handoff"));
  const [busy, setBusy] = useState(false);

  const [intakeForm, setIntakeForm] = useState({
    message: defaultIntakeMessage(locale),
    engagementId: "",
    preferredStartPhase: "auto",
    riskMode: "auto",
    autonomyMode: "auto",
    onlineSearch: "auto",
    skillMode: "auto",
    knowledgeEnabled: true,
    useContextCache: true,
    seedCandidateAssets: true,
  });
  const [operatorIntakePlan, setOperatorIntakePlan] = useState<OperatorIntakePlan | null>(null);
  const [operatorIntakeHistory, setOperatorIntakeHistory] = useState<OperatorIntakeHistoryResponse | null>(null);
  const [operatorIntakeNotice, setOperatorIntakeNotice] = useState(() => t("notice.intake"));

  const [engagementForm, setEngagementForm] = useState({
    engagementId: readStoredEngagementId() || "eng-v2-alpha",
    rootDomains: "example.test",
    cidrs: "",
    asns: "",
    riskMode: "standard_verify",
  });
  const [quotaState, setQuotaState] = useState<QuotaStateResponse | null>(null);
  const [quotaForm, setQuotaForm] = useState<{ quotas: Record<keyof LayeredQuotas, string>; reason: string }>({
    quotas: quotaFormFrom(DEFAULT_QUOTAS),
    reason: t("quota.reason"),
  });
  const [assetForm, setAssetForm] = useState({
    assetType: "subdomain",
    value: "www.example.test",
    riskFlag: "",
  });
  const [passiveForm, setPassiveForm] = useState({
    connectorNames: "scope_seed",
    dryRun: true,
    includeScopeSeeds: true,
    ingestCandidates: true,
  });
  const [probeForm, setProbeForm] = useState({
    dryRun: true,
    maxAssets: "",
    includeTlsx: true,
    includeWafw00f: true,
    includeCdncheck: true,
    includeKatana: false,
    includeNucleiSafe: false,
    includeNaabu: false,
    includeNmap: false,
  });
  const [modelForm, setModelForm] = useState({
    provider: "deepseek_official",
    backend: "auto",
    model: "deepseek-chat",
    baseUrl: "",
    apiPath: "",
    authEnv: "DEEPSEEK_API_KEY",
    apiKey: "",
  });
  const [roleModelForm, setRoleModelForm] = useState({
    inheritDefault: true,
    provider: "",
    backend: "",
    model: "",
    baseUrl: "",
    apiPath: "",
    authEnv: "",
    apiKey: "",
    clearApiKey: false,
    temperature: "",
    maxContextTokens: "",
    maxOutputTokens: "",
    perRunTokenBudget: "",
    maxToolCalls: "",
    fallbackChainJson: "[]",
    notes: "",
  });
  const [mcpConnectorForm, setMcpConnectorForm] = useState({
    serverId: "external-reference",
    enabled: false,
    transport: "stdio",
    commandJson: "[\"npx\", \"-y\", \"@modelcontextprotocol/server-filesystem\", \"/tmp/netsec-mcp-readonly\"]",
    url: "http://127.0.0.1:9900/mcp",
    allowedAgentRoles: "supervisor",
    phases: "report",
    riskLevel: "low",
    promptHint: "Use only after operator review of external MCP tool schemas.",
    notes: "External MCP connector metadata; local Kali tools stay native NetSec adapters.",
    exposeToLlm: false,
    requireSchemaReview: true,
    schemaReviewStatus: "not_started",
    approvedToolNames: "",
  });
  const [mcpToolSchemaForm, setMcpToolSchemaForm] = useState({
    toolName: "external.lookup",
    title: "External lookup",
    description: "Operator-reviewed external MCP tool schema.",
    inputSchemaJson: "{\n  \"type\": \"object\",\n  \"properties\": {\n    \"query\": {\"type\": \"string\"}\n  },\n  \"required\": [\"query\"]\n}",
    outputSchemaJson: "{}",
    allowedAgentRoles: "supervisor",
    phases: "report",
    riskLevel: "low",
    reviewStatus: "pending",
    exposeToLlm: false,
    requiresHumanGate: false,
    requiresPolicyDecision: false,
    notes: "Imported schema is inert until reviewed and exposed.",
  });
  const [mcpProbeForm, setMcpProbeForm] = useState({
    timeoutSeconds: "10",
    protocolVersion: "2025-11-25",
    discoverTools: true,
    importDiscoveredSchemas: false,
  });
  const [mcpProbeResult, setMcpProbeResult] = useState<MCPConnectorProbeResponse | null>(null);
  const [mcpToolCallForm, setMcpToolCallForm] = useState({
    agentRole: "supervisor",
    currentPhase: "report",
    argumentsJson: "{\n  \"query\": \"example\"\n}",
    dryRun: true,
    confirmed: false,
    timeoutSeconds: "30",
    reason: "Operator-reviewed external MCP tool call.",
  });
  const [mcpToolCallResult, setMcpToolCallResult] = useState<MCPExternalToolCallResponse | null>(null);
  const [knowledgeForm, setKnowledgeForm] = useState({
    query: "web asset intelligence",
    sourceId: "operator-web-note",
    title: "Operator Web Recon Note",
    summary: "Operator-reviewed Web Asset Intelligence note.",
    tags: "web,stage1,operator",
    sourceType: "imported_file",
    status: "active",
    trustLevel: "operator_reviewed",
    body:
      "# Operator Web Recon Note\n\nUse approved Web surface evidence, ownership confidence, WAF/CDN signals, and target-bound artifacts before recommending a Host Agent handoff.",
  });
  const [knowledgeOnlineForm, setKnowledgeOnlineForm] = useState({
    provider: "duckduckgo_html",
    query: "latest nuclei safe templates web exposure",
    maxResults: "5",
    baseUrl: "",
    apiKeyEnv: "",
    ttlSeconds: "604800",
    persistResults: true,
    status: "active",
    tags: "online-search,web,untrusted",
  });
  const [knowledgeVersionState, setKnowledgeVersionState] = useState<{
    sourceId: string;
    versions: KnowledgeSourceVersionRecord[];
    diff?: KnowledgeSourceDiffResponse | null;
  }>({
    sourceId: "",
    versions: [],
    diff: null,
  });
  const [skillForm, setSkillForm] = useState({
    draftName: "",
    draftTitle: "",
    successLevel: "l3_candidate",
  });
  const [skillLifecycleForm, setSkillLifecycleForm] = useState({
    selectedSkill: "",
    status: "deprecated",
    importMarkdown:
      "---\nschema_version: v2.skill/1\nname: imported-web-review\nversion: 0.1.0\nstatus: draft\nsummary: Imported reviewed Skill draft.\nreview:\n  sanitized: true\n---\n# Imported Web Review\n\nUse only target-bound evidence and approved scope.\n",
    evalTechnologies: "web",
    evalServices: "http,https",
    evalFamilies: "exposure,weak-configuration",
    evalEvidenceRefs: "manual-evidence-ref",
  });
  const [proposalForm, setProposalForm] = useState({
    toolGroup: "web_surface_safe_probe",
    toolName: "httpx",
    targetValue: "",
    intendedTransition: "",
    riskTags: "",
    claimLevel: "none",
    requiresTargetFacingExecution: true,
    usesCredentials: false,
    mayCreateImpact: false,
    scopeExpansionRequested: false,
  });

  const [assets, setAssets] = useState<Asset[]>([]);
  const [engagements, setEngagements] = useState<EngagementSummary[]>([]);
  const [selectedAssetIds, setSelectedAssetIds] = useState<string[]>([]);
  const [selectedSkillRefs, setSelectedSkillRefs] = useState<string[]>([]);
  const [webAssessment, setWebAssessment] = useState<WebAssessmentResponse | null>(null);
  const [lastWebProbe, setLastWebProbe] = useState<WebSurfaceProbeResponse | null>(null);
  const [assetGraph, setAssetGraph] = useState<AssetGraphResponse | null>(null);
  const [flowState, setFlowState] = useState<FlowStateResponse | null>(null);
  const [flowEval, setFlowEval] = useState<FlowEvalResponse | null>(null);
  const [agentFramework, setAgentFramework] = useState<AgentFrameworkOverviewResponse | null>(null);
  const [agentFrameworkState, setAgentFrameworkState] = useState<EngagementAgentFrameworkStateResponse | null>(null);
  const [agentFrameworkRuns, setAgentFrameworkRuns] = useState<EngagementAgentGraphRunHistoryRecord[]>([]);
  const [lastAgentFrameworkRun, setLastAgentFrameworkRun] = useState<EngagementAgentGraphRunResponse | null>(null);
  const [agentFrameworkNotice, setAgentFrameworkNotice] = useState(
    "Agent framework state is derived from engagement events, approvals, evidence, Knowledge and Skills.",
  );
  const [agentFrameworkRunForm, setAgentFrameworkRunForm] = useState({
    explicitGoal: "",
    maxNodes: "12",
    approvedInterruptIds: "",
    branchId: "",
    requireLangGraph: false,
    runSafeWorkerLoop: false,
    safeWorkerLoopDryRun: true,
    safeWorkerLoopIncludePlanned: false,
    safeWorkerLoopRounds: "3",
    safeWorkerLoopMaxTasks: "4",
  });
  const [conformance, setConformance] = useState<ConformanceReportResponse | null>(null);
  const [agentContext, setAgentContext] = useState<AgentContextResponse | null>(null);
  const [agentToolCatalog, setAgentToolCatalog] = useState<AgentToolCapabilityCatalog | null>(null);
  const [resourceReadResult, setResourceReadResult] = useState<ToolResourceReadResponse | null>(null);
  const [resourceReadBusyUri, setResourceReadBusyUri] = useState("");
  const [agentRuntime, setAgentRuntime] = useState<AgentRuntimeSnapshot | null>(null);
  const [conversationMemory, setConversationMemory] = useState<ConversationMemorySnapshot | null>(null);
  const [selectedMemoryId, setSelectedMemoryId] = useState("");
  const [memoryForm, setMemoryForm] = useState({
    agentRole: "auto" as NonNullable<ConversationMemoryQuery["agent_role"]>,
    query: "",
    tags: "",
    maxItems: "32",
    maxMemoryTokens: "6000",
    includeDeferred: true,
    label: "operator_note",
    note: "",
    priorityOverride: "",
    pin: false,
  });
  const [selectedRuntimeTaskId, setSelectedRuntimeTaskId] = useState("");
  const [runtimeTaskDraft, setRuntimeTaskDraft] = useState({
    agentRole: "web_asset_intelligence",
    title: "Review current Web surface",
    objective: "Turn the latest Web surface into a bounded next step.",
    workerKind: "",
    priority: "70",
    parentTaskId: "",
    dependsOnTaskIds: "",
    targetAssetIds: "",
    hostRunId: "",
    contextFingerprint: "",
  });
  const [runtimeTaskUpdate, setRuntimeTaskUpdate] = useState({
    status: "ready",
    summary: "",
    nextAction: "",
    blockers: "",
    evidenceRefs: "",
    contextFingerprint: "",
  });
  const [runtimeLeaseForm, setRuntimeLeaseForm] = useState({
    holderId: "operator",
    workerId: "",
    ttlSeconds: "1800",
    note: "",
    heartbeatMessage: "",
    releaseStatus: "ready",
    releaseReason: "",
    reapReason: "lease expired without heartbeat",
    branchMode: "retry",
    branchTitle: "",
    branchReason: "",
  });
  const [runtimeWorkerReportForm, setRuntimeWorkerReportForm] = useState({
    status: "completed",
    summary: "Worker completed the assigned task and updated the runtime state.",
    nextAction: "",
    blockers: "",
    evidenceRefs: "",
    artifactRefs: "",
    metricsJson: "{}",
    releaseLease: true,
  });
  const [runtimePlanForm, setRuntimePlanForm] = useState({
    includeSupervisor: true,
    includeCompleted: false,
    workerKinds: "",
    maxTasks: "12",
    reason: "materialize current runtime worker plan",
  });
  const [runtimeClaimForm, setRuntimeClaimForm] = useState({
    agentRole: "auto",
    workerKind: "",
    holderId: "operator",
    workerId: "",
    ttlSeconds: "1800",
    targetAssetIds: "",
    hostRunId: "",
    includePlanned: true,
    includeWaitingUser: false,
    note: "claim next runtime task",
  });
  const [runtimeSchedulerForm, setRuntimeSchedulerForm] = useState({
    ensurePlanMaterialized: true,
    includeSupervisor: false,
    includeCompleted: false,
    includePlanned: true,
    includeWaitingUser: false,
    agentRoles: "",
    workerKinds: "",
    targetAssetIds: "",
    hostRunId: "",
    maxClaims: "4",
    maxActiveLeases: "8",
    perRoleLimitJson: "{}",
    ttlSeconds: "1800",
    holderPrefix: "worker",
    workerIdPrefix: "worker",
    reason: "scheduler tick",
  });
  const [runtimeDispatchForm, setRuntimeDispatchForm] = useState({
    ensurePlanMaterialized: true,
    includePlanned: false,
    includeWaitingUser: false,
    includeCompleted: false,
    agentRoles: "",
    workerKinds: "",
    targetAssetIds: "",
    hostRunId: "",
    maxTasks: "2",
    maxActiveLeases: "4",
    perRoleLimitJson: "{}",
    ttlSeconds: "1800",
    holderPrefix: "dispatcher",
    workerIdPrefix: "dispatcher",
    dryRun: true,
    ingestPassiveCandidates: true,
    loopMaxRounds: "3",
    loopStopOnNoClaims: true,
    loopStopOnBlocker: true,
    loopStopOnWaitingUser: true,
    loopStopOnDeferred: true,
    reason: "dispatch safe runtime workers",
  });
  const [lastRuntimeDispatch, setLastRuntimeDispatch] = useState<AgentRuntimeDispatchResponse | null>(null);
  const [lastRuntimeDispatchLoop, setLastRuntimeDispatchLoop] = useState<AgentRuntimeDispatchLoopResponse | null>(null);
  const [runtimeDispatchJobs, setRuntimeDispatchJobs] = useState<AgentRuntimeDispatchJobRecord[]>([]);
  const [runtimeWorkerPool, setRuntimeWorkerPool] = useState<AgentRuntimeWorkerPoolStatusResponse | null>(null);
  const [lastRuntimeWorkerPoolTick, setLastRuntimeWorkerPoolTick] = useState<AgentRuntimeWorkerPoolTickResponse | null>(null);
  const [runtimeWorkerPoolRunners, setRuntimeWorkerPoolRunners] = useState<AgentRuntimeWorkerPoolRunnerRecord[]>([]);
  const [workerPoolServicePreflight, setWorkerPoolServicePreflight] = useState<WorkerPoolServicePreflightSummary | null>(null);
  const [runtimeWorkerPoolForm, setRuntimeWorkerPoolForm] = useState({
    enabled: false,
    paused: true,
    tickIntervalSeconds: "10",
    notes: "manual alpha worker-pool control; background daemon not attached yet",
    forceTick: false,
  });
  const [workerPoolPreflightForm, setWorkerPoolPreflightForm] = useState({
    repoRoot: "",
    homeDir: "",
    pythonBin: "",
    controlPlaneUrl: "http://127.0.0.1:8765",
    staleAfterSeconds: "120",
    requireOnlineRunner: false,
    checkSystemd: false,
  });
  const [agentContextNotice, setAgentContextNotice] = useState(() => t("notice.guidance"));
  const [runtimeNotice, setRuntimeNotice] = useState("Create or select a runtime task to edit it from the web console.");
  const [selectedRuntimeSessionId, setSelectedRuntimeSessionId] = useState("");
  const [runtimeSessionCockpit, setRuntimeSessionCockpit] = useState<AgentRuntimeSessionCockpitResponse | null>(null);
  const [runtimeSessionForm, setRuntimeSessionForm] = useState({
    reason: "",
    includeChildTasks: true,
    workerPoolControl: "unchanged",
  });
  const [memoryNotice, setMemoryNotice] = useState(() => t("notice.memory"));
  const [agentAutonomyOverride, setAgentAutonomyOverride] = useState("auto");
  const [proposalEvaluation, setProposalEvaluation] = useState<AgentProposalEvaluationResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [evidenceRefs, setEvidenceRefs] = useState<EvidenceReference[]>([]);
  const [hostEvidenceSyncs, setHostEvidenceSyncs] = useState<HostRunEvidenceSyncListResponse["syncs"]>([]);
  const [selectedHostEvidenceSyncId, setSelectedHostEvidenceSyncId] = useState("");
  const [selectedHostEvidenceSyncDetail, setSelectedHostEvidenceSyncDetail] = useState<HostRunEvidenceSyncResponse | null>(null);
  const [hostEvidenceArtifactScope, setHostEvidenceArtifactScope] = useState<"all" | "raw" | "support">("all");
  const [hostEvidenceArtifactSearch, setHostEvidenceArtifactSearch] = useState("");
  const [hostRuns, setHostRuns] = useState<HostRunRecord[]>([]);
  const [selectedHostRunId, setSelectedHostRunId] = useState("");
  const [hostRunRecovery, setHostRunRecovery] = useState<HostRunRecoveryResponse | null>(null);
  const [hostStageState, setHostStageState] = useState<HostStageFrameworkStateResponse | null>(null);
  const [lastHostStageMaterialize, setLastHostStageMaterialize] = useState<HostStageMaterializeResponse | null>(null);
  const [lastHostStageRun, setLastHostStageRun] = useState<HostStageRunResponse | null>(null);
  const [lastRuntimeTaskExecutionEnvelope, setLastRuntimeTaskExecutionEnvelope] = useState<AgentRuntimeTaskExecutionEnvelopeResponse | null>(null);
  const [lastRuntimeTaskToolLoop, setLastRuntimeTaskToolLoop] = useState<AgentToolLoopHistoryResponse | null>(null);
  const [recoveryCheckpointInput, setRecoveryCheckpointInput] = useState("latest");
  const [recoveryNotice, setRecoveryNotice] = useState("Select a Host run to inspect recovery state.");
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [eventCursor, setEventCursor] = useState("");
  const [liveEventsEnabled, setLiveEventsEnabled] = useState(true);
  const [eventFeedTransport, setEventFeedTransport] = useState<"websocket" | "sse" | "poll">("websocket");
  const [eventStreamReconnectTick, setEventStreamReconnectTick] = useState(0);
  const [eventStreamConnected, setEventStreamConnected] = useState(false);
  const [eventFeedStatus, setEventFeedStatus] = useState({
    lastPollAt: "",
    lastNewEventCount: 0,
    totalEventCount: 0,
    hasMore: false,
    cursorFound: true,
    error: "",
  });
  const [agentActions, setAgentActions] = useState<AgentActionCandidate[]>([]);
  const [agentActionMetrics, setAgentActionMetrics] = useState<Record<string, number>>({});
  const [agentActionRetryPreview, setAgentActionRetryPreview] = useState<AgentActionRetryPreviewResponse | null>(null);
  const [report, setReport] = useState<ReportResponse | null>(null);
  const [knowledgeHits, setKnowledgeHits] = useState<KnowledgeSearchHit[]>([]);
  const [knowledgeCatalog, setKnowledgeCatalog] = useState<KnowledgeCatalogEntry[]>([]);
  const [knowledgeIndexRuns, setKnowledgeIndexRuns] = useState<KnowledgeIndexRunRecord[]>([]);
  const [lastOnlineSearch, setLastOnlineSearch] = useState<EngagementKnowledgeOnlineSearchResponse | null>(null);
  const [approvedSkills, setApprovedSkills] = useState<SkillSummary[]>([]);
  const [skillRecommendations, setSkillRecommendations] = useState<SkillRecommendation[]>([]);
  const [skillDrafts, setSkillDrafts] = useState<SkillDraftSummary[]>([]);
  const [skillEvaluations, setSkillEvaluations] = useState<SkillEvaluationRecord[]>([]);
  const [lastSkillExport, setLastSkillExport] = useState<SkillExportResponse | null>(null);
  const [skillVersionState, setSkillVersionState] = useState<{
    skillName: string;
    versions: SkillVersionRecord[];
    diff?: SkillDiffResponse | null;
  }>({
    skillName: "",
    versions: [],
    diff: null,
  });
  const [passiveTools, setPassiveTools] = useState<ToolAvailability[]>([]);
  const [webTools, setWebTools] = useState<ToolAvailability[]>([]);
  const eventCursorRef = useRef("");
  const silentRefreshTimerRef = useRef<number | null>(null);

  const selectedAssets = useMemo(
    () => assets.filter((asset) => selectedAssetIds.includes(asset.asset_id)),
    [assets, selectedAssetIds],
  );
  const activeEngagement = useMemo(
    () => engagements.find((engagement) => engagement.engagement_id === currentEngagementId) || null,
    [engagements, currentEngagementId],
  );
  const displayedQuotas = quotaState?.active_quotas || activeEngagement?.scope_snapshot.quotas || DEFAULT_QUOTAS;
  const baselineQuotas = quotaState?.baseline_quotas || activeEngagement?.scope_snapshot.quotas || DEFAULT_QUOTAS;
  const selectedRoleProfile = useMemo(
    () => roleProfiles.find((profile) => profile.role === selectedModelRole) || null,
    [roleProfiles, selectedModelRole],
  );
  const selectedMcpConnector = useMemo(
    () => mcpConnectorConfig?.connectors.find((connector) => connector.server_id === selectedMcpConnectorId) || null,
    [mcpConnectorConfig, selectedMcpConnectorId],
  );
  const selectedMcpToolSchema = useMemo(
    () =>
      mcpConnectorConfig?.tool_schemas.find(
        (schema) => schema.server_id === selectedMcpConnectorId && schema.tool_name === selectedMcpToolName,
      ) || null,
    [mcpConnectorConfig, selectedMcpConnectorId, selectedMcpToolName],
  );
  const hostModelProfile = useMemo(
    () => roleProfiles.find((profile) => profile.role === "host_pentest") || null,
    [roleProfiles],
  );
  const hostModelReady = Boolean(hostModelProfile?.configured ?? modelProvider?.configured);
  const selectedHostRun = useMemo(
    () => hostRuns.find((run) => run.run_id === selectedHostRunId) || null,
    [hostRuns, selectedHostRunId],
  );
  const selectedHostActionGateIds = useMemo(
    () => (hostStageState?.state.pending_gate_ids || []).filter((gateId) => gateId !== "host_runtime_start"),
    [hostStageState],
  );
  const evidenceCounts = useMemo(() => evidenceStageCounts(evidenceRefs), [evidenceRefs]);
  const latestHostEvidenceSync = useMemo(
    () => hostEvidenceSyncs[0] || null,
    [hostEvidenceSyncs],
  );
  const hostEvidenceSyncsForSelectedRun = useMemo(
    () => (selectedHostRunId ? hostEvidenceSyncs.filter((sync) => sync.run_id === selectedHostRunId) : hostEvidenceSyncs),
    [hostEvidenceSyncs, selectedHostRunId],
  );
  const selectedHostEvidenceSync = useMemo(
    () =>
      hostEvidenceSyncs.find((sync) => sync.sync_id === selectedHostEvidenceSyncId) ||
      hostEvidenceSyncsForSelectedRun[0] ||
      latestHostEvidenceSync ||
      null,
    [hostEvidenceSyncs, hostEvidenceSyncsForSelectedRun, latestHostEvidenceSync, selectedHostEvidenceSyncId],
  );
  const selectedHostEvidenceSyncRecord = useMemo(
    () => selectedHostEvidenceSyncDetail?.sync || selectedHostEvidenceSync || null,
    [selectedHostEvidenceSync, selectedHostEvidenceSyncDetail],
  );
  const selectedHostEvidenceArtifactCounts = useMemo(
    () => artifactKindCounts(selectedHostEvidenceSyncRecord?.artifacts || []),
    [selectedHostEvidenceSyncRecord],
  );
  const selectedHostEvidenceArtifactRefs = useMemo(
    () => evidenceStageCounts(selectedHostEvidenceSyncRecord?.evidence_refs || []),
    [selectedHostEvidenceSyncRecord],
  );
  const selectedHostEvidenceRecovery = useMemo(
    () => selectedHostEvidenceSyncDetail?.recovery || (selectedHostRun?.run_id === selectedHostEvidenceSyncRecord?.run_id ? hostRunRecovery : null),
    [hostRunRecovery, selectedHostEvidenceSyncDetail, selectedHostEvidenceSyncRecord?.run_id, selectedHostRun?.run_id],
  );
  const selectedHostEvidenceArtifacts = useMemo(() => {
    const rows = selectedHostEvidenceSyncRecord?.artifacts || [];
    const query = hostEvidenceArtifactSearch.trim().toLowerCase();
    return rows.filter((artifact) => {
      if (hostEvidenceArtifactScope === "raw" && artifact.kind !== "raw") {
        return false;
      }
      if (hostEvidenceArtifactScope === "support" && artifact.kind === "raw") {
        return false;
      }
      if (!query) {
        return true;
      }
      const haystack = [
        artifact.kind,
        artifact.artifact_uri,
        artifact.artifact_hash,
        artifact.evidence_type,
        artifact.tool_id,
        artifact.stream,
        artifact.sequence,
      ]
        .map((value) => String(value || "").toLowerCase())
        .join(" ");
      return haystack.includes(query);
    });
  }, [hostEvidenceArtifactScope, hostEvidenceArtifactSearch, selectedHostEvidenceSyncRecord]);
  const missingPassiveTools = useMemo(
    () => passiveTools.filter((tool) => !tool.available).map((tool) => tool.binary),
    [passiveTools],
  );
  const missingWebTools = useMemo(
    () => webTools.filter((tool) => !tool.available).map((tool) => tool.binary),
    [webTools],
  );
  const assessedAssetIds = useMemo(
    () => new Set(webAssessment?.asset_ids || []),
    [webAssessment],
  );
  const selectedPendingApproval = useMemo(
    () => selectedAssets.filter((asset) => asset.status !== "approved"),
    [selectedAssets],
  );
  const selectedMissingAssessment = useMemo(
    () =>
      selectedAssets.filter(
        (asset) => asset.status === "approved" && !isDirectHostAsset(asset) && !assessedAssetIds.has(asset.asset_id),
      ),
    [selectedAssets, assessedAssetIds],
  );
  const selectedReadyForHandoff = useMemo(
    () =>
      selectedAssets.filter(
        (asset) => asset.status === "approved" && (isDirectHostAsset(asset) || assessedAssetIds.has(asset.asset_id)),
      ),
    [selectedAssets, assessedAssetIds],
  );
  const activeAgentToolCatalog = useMemo(
    () => agentToolCatalog || agentContext?.tool_catalog || null,
    [agentToolCatalog, agentContext],
  );
  const selectedRuntimeTask = useMemo(
    () => agentRuntime?.tasks.find((task) => task.task_id === selectedRuntimeTaskId) || null,
    [agentRuntime, selectedRuntimeTaskId],
  );
  const selectedRuntimeSession = useMemo(
    () => agentRuntime?.sessions.find((session) => session.session_id === selectedRuntimeSessionId) || null,
    [agentRuntime, selectedRuntimeSessionId],
  );
  const selectedRuntimeSessionTaskId = useMemo(
    () => (selectedRuntimeTask?.session_id === selectedRuntimeSessionId ? selectedRuntimeTask.task_id : ""),
    [selectedRuntimeSessionId, selectedRuntimeTask],
  );
  const selectedRuntimeTaskMetadata = useMemo(
    () => (selectedRuntimeTask ? objectValue(selectedRuntimeTask.metadata) : null),
    [selectedRuntimeTask],
  );
  const selectedRuntimeTaskHostProgress = useMemo(
    () => hostStageProgressSummary(selectedRuntimeTaskMetadata),
    [selectedRuntimeTaskMetadata],
  );
  const selectedMemoryItem = useMemo(
    () =>
      conversationMemory?.items.find((item) => item.memory_id === selectedMemoryId) ||
      conversationMemory?.retained_items.find((item) => item.memory_id === selectedMemoryId) ||
      null,
    [conversationMemory, selectedMemoryId],
  );

  useEffect(() => {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(STORAGE_KEY, currentEngagementId);
    }
  }, [currentEngagementId]);

  useEffect(() => {
    setSelectedAssetIds((current) => current.filter((assetId) => assets.some((asset) => asset.asset_id === assetId)));
  }, [assets]);

  useEffect(() => {
    if (!hostRuns.length) {
      setSelectedHostRunId("");
      setHostRunRecovery(null);
      setRecoveryNotice("Prepare a Host run to inspect recovery state.");
      return;
    }
    setSelectedHostRunId((current) => {
      if (current && hostRuns.some((run) => run.run_id === current)) {
        return current;
      }
      return hostRuns[hostRuns.length - 1]?.run_id || "";
    });
  }, [hostRuns]);

  useEffect(() => {
    if (!hostEvidenceSyncsForSelectedRun.length) {
      setSelectedHostEvidenceSyncId("");
      return;
    }
    setSelectedHostEvidenceSyncId((current) =>
      hostEvidenceSyncsForSelectedRun.some((sync) => sync.sync_id === current)
        ? current
        : hostEvidenceSyncsForSelectedRun[0]?.sync_id || "",
    );
  }, [hostEvidenceSyncsForSelectedRun]);

  useEffect(() => {
    if (!currentEngagementId || !selectedHostEvidenceSyncId) {
      setSelectedHostEvidenceSyncDetail(null);
      return;
    }
    void loadHostEvidenceSyncDetail(currentEngagementId, selectedHostEvidenceSyncId);
  }, [currentEngagementId, selectedHostEvidenceSyncId]);

  useEffect(() => {
    void refreshGlobal();
  }, []);

  useEffect(() => {
    setNotice(t("notice.ready"));
    setKnowledgeNotice(t("notice.knowledge"));
    setSkillNotice(t("notice.skill"));
    setHandoffPreview(t("notice.handoff"));
    setAgentContextNotice(t("notice.guidance"));
    setMemoryNotice(t("notice.memory"));
    setQuotaForm((current) => ({
      ...current,
      reason: [DEFAULT_QUOTA_REASON_ZH, DEFAULT_QUOTA_REASON_EN, ""].includes(current.reason)
        ? t("quota.reason")
        : current.reason,
    }));
    setIntakeForm((current) => {
      const knownDefaults = [defaultIntakeMessage("zh-CN"), defaultIntakeMessage("en-US")];
      return knownDefaults.includes(current.message) ? { ...current, message: defaultIntakeMessage(locale) } : current;
    });
    if (!operatorIntakePlan) {
      setOperatorIntakeNotice(t("notice.intake"));
    }
    if (currentEngagementId) {
      void refreshEngagement(currentEngagementId, { silent: true, includeEvents: false });
    }
  }, [locale]);

  useEffect(() => {
    if (currentEngagementId) {
      setLastWebProbe(null);
      setAgentActionRetryPreview(null);
      setAgentContext(null);
      setAgentToolCatalog(null);
      setAgentFrameworkState(null);
      setAgentFrameworkRuns([]);
      setLastAgentFrameworkRun(null);
      setAgentRuntime(null);
      setLastRuntimeDispatch(null);
      setLastRuntimeDispatchLoop(null);
      setRuntimeDispatchJobs([]);
      setRuntimeWorkerPool(null);
      setLastRuntimeWorkerPoolTick(null);
      setWorkerPoolServicePreflight(null);
      setConversationMemory(null);
      setQuotaState(null);
      setEvents([]);
      setEventCursor("");
      eventCursorRef.current = "";
      setEventStreamConnected(false);
      setEventFeedStatus({
        lastPollAt: "",
        lastNewEventCount: 0,
        totalEventCount: 0,
        hasMore: false,
        cursorFound: true,
        error: "",
      });
      setSelectedMemoryId("");
      setSelectedRuntimeSessionId("");
      setRuntimeSessionCockpit(null);
      setRuntimeSessionForm({ reason: "", includeChildTasks: true, workerPoolControl: "unchanged" });
      setProposalEvaluation(null);
      setAgentContextNotice(t("notice.guidance"));
      setMemoryNotice(t("notice.memory"));
      void refreshEngagement(currentEngagementId);
    }
  }, [currentEngagementId]);

  useEffect(() => {
    if (!currentEngagementId || !liveEventsEnabled || eventFeedTransport !== "poll") {
      return;
    }
    let cancelled = false;
    let inFlight = false;
    const poll = async () => {
      if (cancelled || inFlight) {
        return;
      }
      inFlight = true;
      try {
        await pollEngagementEvents(currentEngagementId, eventCursor);
      } catch (error) {
        if (!cancelled) {
          setEventFeedStatus((current) => ({
            ...current,
            lastPollAt: new Date().toISOString(),
            error: error instanceof Error ? error.message : String(error),
          }));
        }
      } finally {
        inFlight = false;
      }
    };
    const handle = window.setInterval(() => {
      void poll();
    }, 4000);
    return () => {
      cancelled = true;
      window.clearInterval(handle);
    };
  }, [currentEngagementId, eventCursor, eventFeedTransport, liveEventsEnabled]);

  useEffect(() => {
    if (!currentEngagementId || !liveEventsEnabled || eventFeedTransport !== "websocket") {
      setEventStreamConnected(false);
      return;
    }
    if (typeof window === "undefined" || typeof window.WebSocket === "undefined") {
      setEventFeedStatus((current) => ({
        ...current,
        error: "WebSocket is not available; switch to SSE or poll transport.",
      }));
      return;
    }
    let closed = false;
    let reconnectTimer: number | null = null;
    const scheduleReconnect = (reason: string) => {
      if (closed) {
        return;
      }
      setEventStreamConnected(false);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: reason,
      }));
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      reconnectTimer = window.setTimeout(() => {
        if (!closed && liveEventsEnabled && eventFeedTransport === "websocket") {
          setEventStreamReconnectTick((current) => current + 1);
        }
      }, 1500);
    };
    const socket = new window.WebSocket(
      api.eventsWebSocketUrl(currentEngagementId, {
        afterEventId: eventCursorRef.current || null,
        maxEvents: 1000,
        idleTimeoutSeconds: 120,
        pollIntervalSeconds: 1,
      }),
    );
    socket.onopen = () => {
      if (closed) {
        return;
      }
      setEventStreamConnected(true);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: "",
      }));
    };
    socket.onmessage = (message) => {
      const data = parseStreamJson(message.data);
      if (!data) {
        scheduleReconnect("WebSocket stream returned malformed JSON; reconnecting from the last event cursor.");
        return;
      }
      const type = String(data?.type || "");
      if (type === "agent_event") {
        const event = objectValue(data?.event) as unknown as AgentEvent | null;
        const cursor = String(data?.cursor || event?.event_id || "");
        if (!event?.event_id) {
          return;
        }
        eventCursorRef.current = cursor || event.event_id;
        setEventCursor(eventCursorRef.current);
        setEvents((current) => mergeEvents(current, [event]));
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          lastNewEventCount: 1,
          totalEventCount: current.totalEventCount + 1,
          hasMore: Boolean(data?.has_more),
          cursorFound: true,
          error: "",
        }));
        scheduleSilentEngagementRefresh(currentEngagementId);
        return;
      }
      if (type === "cursor_reset") {
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          lastNewEventCount: numberValue(data?.recovered_event_count, 0),
          totalEventCount: numberValue(data?.total_event_count, current.totalEventCount),
          hasMore: false,
          cursorFound: false,
          error: "",
        }));
        return;
      }
      if (type === "heartbeat" || type === "stream_opened") {
        const cursor = String(data?.cursor || eventCursorRef.current || "");
        if (cursor) {
          eventCursorRef.current = cursor;
          setEventCursor(cursor);
        }
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          totalEventCount: numberValue(data?.total_event_count, current.totalEventCount),
          error: "",
        }));
        return;
      }
      if (type === "stream_closed") {
        scheduleReconnect("WebSocket stream reached its idle/max-events boundary; reconnecting from the last cursor.");
        return;
      }
      if (type === "stream_error") {
        scheduleReconnect(String(data?.error || "WebSocket stream error; reconnecting."));
      }
    };
    socket.onerror = () => {
      if (closed) {
        return;
      }
      scheduleReconnect("WebSocket stream interrupted; reconnecting from the last event cursor.");
    };
    socket.onclose = () => {
      if (!closed) {
        scheduleReconnect("WebSocket stream closed; reconnecting from the last event cursor.");
      }
    };
    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      socket.close();
      setEventStreamConnected(false);
    };
  }, [currentEngagementId, eventFeedTransport, eventStreamReconnectTick, liveEventsEnabled]);

  useEffect(() => {
    if (!currentEngagementId || !liveEventsEnabled || eventFeedTransport !== "sse") {
      setEventStreamConnected(false);
      return;
    }
    if (typeof window === "undefined" || typeof window.EventSource === "undefined") {
      setEventFeedStatus((current) => ({
        ...current,
        error: "EventSource is not available; switch to poll transport.",
      }));
      return;
    }
    let closed = false;
    const source = new window.EventSource(
      api.eventsStreamUrl(currentEngagementId, {
        afterEventId: eventCursorRef.current || null,
        maxEvents: 1000,
        idleTimeoutSeconds: 120,
        pollIntervalSeconds: 1,
      }),
    );
    source.onopen = () => {
      if (closed) {
        return;
      }
      setEventStreamConnected(true);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: "",
      }));
    };
    source.addEventListener("agent_event", (message) => {
      const data = parseStreamJson(message.data);
      if (!data) {
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          error: "SSE agent_event payload was malformed; EventSource will continue from the last cursor.",
        }));
        return;
      }
      const event = objectValue(data?.event) as unknown as AgentEvent | null;
      const cursor = String(data?.cursor || event?.event_id || "");
      if (!event?.event_id) {
        return;
      }
      eventCursorRef.current = cursor || event.event_id;
      setEventCursor(eventCursorRef.current);
      setEvents((current) => mergeEvents(current, [event]));
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        lastNewEventCount: 1,
        totalEventCount: current.totalEventCount + 1,
        hasMore: Boolean(data?.has_more),
        cursorFound: true,
        error: "",
      }));
      scheduleSilentEngagementRefresh(currentEngagementId);
    });
    source.addEventListener("cursor_reset", (message) => {
      const data = parseStreamJson(message.data);
      if (!data) {
        return;
      }
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        lastNewEventCount: numberValue(data?.recovered_event_count, 0),
        totalEventCount: numberValue(data?.total_event_count, current.totalEventCount),
        hasMore: false,
        cursorFound: false,
        error: "",
      }));
    });
    source.addEventListener("heartbeat", (message) => {
      const data = parseStreamJson(message.data);
      if (!data) {
        return;
      }
      const cursor = String(data?.cursor || eventCursorRef.current || "");
      if (cursor) {
        eventCursorRef.current = cursor;
        setEventCursor(cursor);
      }
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        totalEventCount: numberValue(data?.total_event_count, current.totalEventCount),
        error: "",
      }));
    });
    source.addEventListener("stream_closed", () => {
      if (!closed) {
        setEventStreamConnected(false);
      }
    });
    source.onerror = () => {
      if (closed) {
        return;
      }
      setEventStreamConnected(false);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: "SSE stream interrupted; EventSource will retry or switch to poll.",
      }));
    };
    return () => {
      closed = true;
      source.close();
      setEventStreamConnected(false);
    };
  }, [currentEngagementId, eventFeedTransport, liveEventsEnabled]);

  useEffect(() => {
    if (!agentRuntime?.tasks.length) {
      setSelectedRuntimeTaskId("");
      return;
    }
    setSelectedRuntimeTaskId((current) => {
      if (current && agentRuntime.tasks.some((task) => task.task_id === current)) {
        return current;
      }
      if (agentRuntime.current_task_id && agentRuntime.tasks.some((task) => task.task_id === agentRuntime.current_task_id)) {
        return agentRuntime.current_task_id;
      }
      return agentRuntime.tasks[0]?.task_id || "";
    });
  }, [agentRuntime]);

  useEffect(() => {
    if (!agentRuntime?.sessions.length) {
      setSelectedRuntimeSessionId("");
      setRuntimeSessionCockpit(null);
      return;
    }
    setSelectedRuntimeSessionId((current) => {
      if (current && agentRuntime.sessions.some((session) => session.session_id === current)) {
        return current;
      }
      const selectedTaskSession = agentRuntime.tasks.find((task) => task.task_id === selectedRuntimeTaskId)?.session_id;
      if (selectedTaskSession && agentRuntime.sessions.some((session) => session.session_id === selectedTaskSession)) {
        return selectedTaskSession;
      }
      return agentRuntime.sessions[0]?.session_id || "";
    });
  }, [agentRuntime, selectedRuntimeTaskId]);

  useEffect(() => {
    if (!currentEngagementId || !selectedRuntimeSessionId) {
      setRuntimeSessionCockpit(null);
      return;
    }
    let cancelled = false;
    const taskId = selectedRuntimeSessionTaskId;
    void api
      .agentRuntimeSessionCockpit(currentEngagementId, selectedRuntimeSessionId, taskId)
      .then((payload) => {
        if (cancelled) {
          return;
        }
        const cockpit = payload as AgentRuntimeSessionCockpitResponse;
        setRuntimeSessionCockpit(cockpit);
        setAgentRuntime(cockpit.snapshot);
        setSelectedRuntimeTaskId(cockpit.focus_task.task.task_id);
      })
      .catch((error) => {
        if (!cancelled) {
          setRuntimeNotice(`Session cockpit unavailable: ${error instanceof Error ? error.message : String(error)}`);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [currentEngagementId, selectedRuntimeSessionId, selectedRuntimeSessionTaskId]);

  useEffect(() => {
    if (!conversationMemory?.items.length && !conversationMemory?.retained_items.length) {
      setSelectedMemoryId("");
      return;
    }
    const memoryItems = conversationMemory.retained_items.length ? conversationMemory.retained_items : conversationMemory.items;
    setSelectedMemoryId((current) => {
      if (current && memoryItems.some((item) => item.memory_id === current)) {
        return current;
      }
      return memoryItems[0]?.memory_id || "";
    });
  }, [conversationMemory]);

  useEffect(() => {
    if (!runtimeWorkerPool) {
      return;
    }
    setRuntimeWorkerPoolForm((current) => ({
      ...current,
      enabled: runtimeWorkerPool.policy.enabled,
      paused: runtimeWorkerPool.policy.paused,
      tickIntervalSeconds: String(runtimeWorkerPool.policy.tick_interval_seconds),
      notes: runtimeWorkerPool.policy.notes || current.notes,
    }));
  }, [runtimeWorkerPool]);

  useEffect(() => {
    if (currentEngagementId && selectedHostRunId) {
      void loadHostRunRecovery(currentEngagementId, selectedHostRunId);
    }
  }, [currentEngagementId, selectedHostRunId]);

  useEffect(() => {
    if (!modelProvider) {
      return;
    }
    setModelForm((current) => ({
      ...current,
      provider: modelProvider.provider || current.provider,
      backend: modelProvider.backend || current.backend,
      model: modelProvider.model || current.model,
      baseUrl: modelProvider.base_url || "",
      apiPath: modelProvider.api_path || "",
      authEnv: modelProvider.auth_env || current.authEnv,
    }));
  }, [modelProvider]);

  useEffect(() => {
    if (!selectedRoleProfile) {
      return;
    }
    setRoleModelForm({
      inheritDefault: selectedRoleProfile.inherit_default,
      provider: selectedRoleProfile.profile_provider || "",
      backend: selectedRoleProfile.profile_backend || "",
      model: selectedRoleProfile.profile_model || "",
      baseUrl: selectedRoleProfile.profile_base_url || "",
      apiPath: selectedRoleProfile.profile_api_path || "",
      authEnv: selectedRoleProfile.profile_auth_env || "",
      apiKey: "",
      clearApiKey: false,
      temperature: selectedRoleProfile.temperature === null ? "" : String(selectedRoleProfile.temperature),
      maxContextTokens: selectedRoleProfile.max_context_tokens === null ? "" : String(selectedRoleProfile.max_context_tokens),
      maxOutputTokens: selectedRoleProfile.max_output_tokens === null ? "" : String(selectedRoleProfile.max_output_tokens),
      perRunTokenBudget: selectedRoleProfile.per_run_token_budget === null ? "" : String(selectedRoleProfile.per_run_token_budget),
      maxToolCalls: selectedRoleProfile.max_tool_calls === null ? "" : String(selectedRoleProfile.max_tool_calls),
      fallbackChainJson: JSON.stringify(selectedRoleProfile.fallback_routes || [], null, 2),
      notes: selectedRoleProfile.notes || "",
    });
  }, [selectedRoleProfile]);

  useEffect(() => {
    if (!mcpConnectorConfig?.connectors.length) {
      setSelectedMcpConnectorId("");
      return;
    }
    setSelectedMcpConnectorId((current) =>
      current && mcpConnectorConfig.connectors.some((connector) => connector.server_id === current)
        ? current
        : mcpConnectorConfig.connectors[0]?.server_id || "",
    );
  }, [mcpConnectorConfig]);

  useEffect(() => {
    if (!selectedMcpConnector) {
      return;
    }
    setMcpConnectorForm({
      serverId: selectedMcpConnector.server_id,
      enabled: selectedMcpConnector.enabled,
      transport: selectedMcpConnector.transport,
      commandJson: JSON.stringify(selectedMcpConnector.command || [], null, 2),
      url: selectedMcpConnector.url || "",
      allowedAgentRoles: selectedMcpConnector.allowed_agent_roles.join(", "),
      phases: selectedMcpConnector.phases.join(", "),
      riskLevel: selectedMcpConnector.risk_level,
      promptHint: selectedMcpConnector.prompt_hint || "",
      notes: selectedMcpConnector.notes || "",
      exposeToLlm: selectedMcpConnector.expose_to_llm,
      requireSchemaReview: selectedMcpConnector.require_schema_review,
      schemaReviewStatus: selectedMcpConnector.schema_review_status,
      approvedToolNames: selectedMcpConnector.approved_tool_names.join(", "),
    });
  }, [selectedMcpConnector]);

  useEffect(() => {
    if (!selectedMcpConnectorId || !mcpConnectorConfig?.tool_schemas.length) {
      setSelectedMcpToolName("");
      return;
    }
    const connectorSchemas = mcpConnectorConfig.tool_schemas.filter((schema) => schema.server_id === selectedMcpConnectorId);
    setSelectedMcpToolName((current) =>
      current && connectorSchemas.some((schema) => schema.tool_name === current)
        ? current
        : connectorSchemas[0]?.tool_name || "",
    );
  }, [mcpConnectorConfig, selectedMcpConnectorId]);

  useEffect(() => {
    if (!selectedMcpToolSchema) {
      return;
    }
    setMcpToolSchemaForm({
      toolName: selectedMcpToolSchema.tool_name,
      title: selectedMcpToolSchema.title || selectedMcpToolSchema.tool_name,
      description: selectedMcpToolSchema.description || "",
      inputSchemaJson: JSON.stringify(selectedMcpToolSchema.input_schema || {}, null, 2),
      outputSchemaJson: JSON.stringify(selectedMcpToolSchema.output_schema || {}, null, 2),
      allowedAgentRoles: selectedMcpToolSchema.allowed_agent_roles.join(", "),
      phases: selectedMcpToolSchema.phases.join(", "),
      riskLevel: selectedMcpToolSchema.risk_level,
      reviewStatus: selectedMcpToolSchema.review_status,
      exposeToLlm: selectedMcpToolSchema.expose_to_llm,
      requiresHumanGate: selectedMcpToolSchema.requires_human_gate,
      requiresPolicyDecision: selectedMcpToolSchema.requires_policy_decision,
      notes: selectedMcpToolSchema.notes || "",
    });
    setMcpToolCallForm((current) => ({
      ...current,
      argumentsJson: exampleArgumentsFromJsonSchema(selectedMcpToolSchema.input_schema || {}),
    }));
  }, [selectedMcpToolSchema]);

  async function refreshGlobal() {
    const [
      healthPayload,
      modelPayload,
      modelCapabilityPayload,
      mcpConnectorPayload,
      frameworkPayload,
      engagementPayload,
      passiveToolPayload,
      webToolPayload,
      catalogPayload,
      indexRunPayload,
      skillPayload,
      draftPayload,
      skillEvalPayload,
    ] = await Promise.all([
      safe(api.health() as Promise<HealthStatus>),
      safe(api.modelProvider() as Promise<ModelProviderStatusResponse>),
      safe(api.modelProviderCapabilities() as Promise<ModelProviderCapabilityCatalog>),
      safe(api.mcpConnectors() as Promise<MCPConnectorConfigResponse>),
      safe(api.agentFramework() as Promise<AgentFrameworkOverviewResponse>),
      safe(api.listEngagements() as Promise<{ engagements: EngagementSummary[] }>),
      safe(api.passiveDiscoveryTools() as Promise<{ tools: ToolAvailability[] }>),
      safe(api.webSurfaceTools() as Promise<{ tools: ToolAvailability[] }>),
      safe(api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>),
      safe(api.knowledgeIndexRuns() as Promise<KnowledgeIndexRunListResponse>),
      safe(api.skills() as Promise<{ skills: SkillSummary[] }>),
      safe(api.skillDrafts() as Promise<{ drafts: SkillDraftSummary[] }>),
      safe(api.skillEvaluations() as Promise<SkillEvaluationListResponse>),
    ]);
    if (healthPayload) setHealth(healthPayload);
    if (modelPayload) {
      setModelProvider(modelPayload.model_provider);
      setRoleProfiles(modelPayload.role_profiles || []);
    }
    if (modelCapabilityPayload) setModelProviderCapabilities(modelCapabilityPayload);
    if (mcpConnectorPayload) setMcpConnectorConfig(mcpConnectorPayload);
    if (frameworkPayload) setAgentFramework(frameworkPayload);
    if (engagementPayload) setEngagements(engagementPayload.engagements || []);
    if (passiveToolPayload) setPassiveTools(passiveToolPayload.tools || []);
    if (webToolPayload) setWebTools(webToolPayload.tools || []);
    if (catalogPayload) setKnowledgeCatalog(catalogPayload.entries || []);
    if (indexRunPayload) setKnowledgeIndexRuns(indexRunPayload.index_runs || []);
    if (skillPayload) setApprovedSkills(skillPayload.skills || []);
    if (draftPayload) setSkillDrafts(draftPayload.drafts || []);
    if (skillEvalPayload) setSkillEvaluations(skillEvalPayload.evaluations || []);
  }

  async function refreshEngagement(
    engagementId = currentEngagementId,
    options: { silent?: boolean; includeEvents?: boolean } = {},
  ) {
    if (!engagementId) {
      return;
    }
    const includeEvents = options.includeEvents !== false;
    if (!options.silent) {
      setBusy(true);
    }
    const [
      assetsPayload,
      flowPayload,
      assessmentPayload,
      graphPayload,
      evidencePayload,
      frameworkStatePayload,
      frameworkRunsPayload,
      readinessPayload,
      runtimePayload,
      runtimeDispatchJobPayload,
      runtimeWorkerPoolPayload,
      runtimeWorkerPoolRunnerPayload,
      memoryPayload,
      conformancePayload,
      hostEvidenceSyncPayload,
      hostRunPayload,
      eventPayload,
      agentActionPayload,
      reportPayload,
      operatorIntakePayload,
      quotaPayload,
    ] = await Promise.all([
      safe(api.listAssets(engagementId) as Promise<{ assets: Asset[] }>),
      safe(api.flowState(engagementId) as Promise<FlowStateResponse>),
      safe(api.webAssessment(engagementId) as Promise<WebAssessmentResponse>),
      safe(api.assetGraph(engagementId) as Promise<AssetGraphResponse>),
      safe(api.evidence(engagementId) as Promise<{ evidence_refs: EvidenceReference[] }>),
      safe(api.engagementAgentFrameworkState(engagementId) as Promise<EngagementAgentFrameworkStateResponse>),
      safe(api.engagementAgentFrameworkRuns(engagementId) as Promise<EngagementAgentGraphRunHistoryResponse>),
      safe(api.readiness(engagementId) as Promise<ReadinessResponse>),
      safe(api.agentRuntime(engagementId) as Promise<AgentRuntimeSnapshot>),
      safe(api.agentRuntimeDispatchJobs(engagementId) as Promise<AgentRuntimeDispatchJobListResponse>),
      safe(api.agentRuntimeWorkerPool(engagementId) as Promise<AgentRuntimeWorkerPoolStatusResponse>),
      safe(api.agentRuntimeWorkerPoolRunners(engagementId) as Promise<AgentRuntimeWorkerPoolRunnerListResponse>),
      safe(api.conversationMemory(engagementId) as Promise<ConversationMemorySnapshot>),
      safe(api.conformance(engagementId) as Promise<ConformanceReportResponse>),
      safe(api.hostEvidenceSyncs(engagementId) as Promise<HostRunEvidenceSyncListResponse>),
      safe(api.hostRuns(engagementId) as Promise<{ host_runs: HostRunRecord[] }>),
      includeEvents ? safe(api.events(engagementId) as Promise<EventListResponse>) : Promise.resolve(null),
      safe(api.agentActions(engagementId) as Promise<AgentActionCandidateListResponse>),
      safe(api.report(engagementId, { language: responseLanguage }) as Promise<ReportResponse>),
      safe(api.operatorIntakeHistory(engagementId) as Promise<OperatorIntakeHistoryResponse>),
      safe(api.quotas(engagementId) as Promise<QuotaStateResponse>),
    ]);
    if (assetsPayload) setAssets(assetsPayload.assets || []);
    if (flowPayload) setFlowState(flowPayload);
    if (assessmentPayload) setWebAssessment(assessmentPayload);
    if (graphPayload) setAssetGraph(graphPayload);
    if (evidencePayload) setEvidenceRefs(evidencePayload.evidence_refs || []);
    if (frameworkStatePayload) setAgentFrameworkState(frameworkStatePayload);
    if (frameworkRunsPayload) setAgentFrameworkRuns(frameworkRunsPayload.runs || []);
    if (readinessPayload) setReadiness(readinessPayload);
    if (runtimePayload) setAgentRuntime(runtimePayload);
    if (runtimeDispatchJobPayload) setRuntimeDispatchJobs(runtimeDispatchJobPayload.jobs || []);
    if (runtimeWorkerPoolPayload) setRuntimeWorkerPool(runtimeWorkerPoolPayload);
    if (runtimeWorkerPoolRunnerPayload) setRuntimeWorkerPoolRunners(runtimeWorkerPoolRunnerPayload.runners || []);
    if (memoryPayload) setConversationMemory(memoryPayload);
    if (conformancePayload) setConformance(conformancePayload);
    if (hostEvidenceSyncPayload) setHostEvidenceSyncs(hostEvidenceSyncPayload.syncs || []);
    if (hostRunPayload) setHostRuns(hostRunPayload.host_runs || []);
    if (eventPayload) {
      setEvents(eventPayload.events || []);
      const nextCursor = eventPayload.next_cursor || eventPayload.events[eventPayload.events.length - 1]?.event_id || "";
      eventCursorRef.current = nextCursor;
      setEventCursor(nextCursor);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        lastNewEventCount: eventPayload.event_count,
        totalEventCount: eventPayload.total_event_count,
        hasMore: eventPayload.has_more,
        cursorFound: eventPayload.cursor_found,
        error: "",
      }));
    }
    if (agentActionPayload) {
      setAgentActions(agentActionPayload.candidates || []);
      setAgentActionMetrics(agentActionPayload.metrics || {});
    }
    if (reportPayload) setReport(reportPayload);
    if (operatorIntakePayload) {
      setOperatorIntakeHistory(operatorIntakePayload);
      if (operatorIntakePayload.latest_plan) {
        setOperatorIntakePlan(operatorIntakePayload.latest_plan);
        setOperatorIntakeNotice(
          t("cockpit.restored", { planId: compact(operatorIntakePayload.latest_plan.plan_id, 18) }),
        );
      }
    }
    if (quotaPayload) {
      setQuotaState(quotaPayload);
      setQuotaForm((current) => ({ ...current, quotas: quotaFormFrom(quotaPayload.active_quotas) }));
    }
    if (!options.silent) {
      setBusy(false);
    }
  }

  async function pollEngagementEvents(engagementId = currentEngagementId, cursor = eventCursor) {
    if (!engagementId) {
      return;
    }
    const payload = await api.events(engagementId, { afterEventId: cursor || null, limit: 200 }) as EventListResponse;
    setEventFeedStatus({
      lastPollAt: new Date().toISOString(),
      lastNewEventCount: payload.event_count,
      totalEventCount: payload.total_event_count,
      hasMore: payload.has_more,
      cursorFound: payload.cursor_found,
      error: "",
    });
    if (payload.next_cursor) {
      eventCursorRef.current = payload.next_cursor;
      setEventCursor(payload.next_cursor);
    }
    if (!payload.events.length) {
      return;
    }
    setEvents((current) => mergeEvents(current, payload.events));
    await refreshEngagement(engagementId, { silent: true, includeEvents: false });
  }

  function scheduleSilentEngagementRefresh(engagementId = currentEngagementId) {
    if (!engagementId || typeof window === "undefined") {
      return;
    }
    if (silentRefreshTimerRef.current !== null) {
      return;
    }
    silentRefreshTimerRef.current = window.setTimeout(() => {
      silentRefreshTimerRef.current = null;
      void refreshEngagement(engagementId, { silent: true, includeEvents: false });
    }, 350);
  }

  async function loadHostRunRecovery(engagementId = currentEngagementId, runId = selectedHostRunId) {
    if (!engagementId || !runId) {
      setHostRunRecovery(null);
      setHostStageState(null);
      setLastHostStageRun(null);
      setRecoveryNotice("Select a Host run to inspect recovery state.");
      return;
    }
    setHostRunRecovery(null);
    setHostStageState(null);
    setLastHostStageRun(null);
    setRecoveryNotice(`Loading recovery state for ${runId}...`);
    const [payload, stagePayload] = await Promise.all([
      safe(api.hostRunRecovery(engagementId, runId) as Promise<{ recovery: HostRunRecoveryResponse }>),
      safe(api.hostStageFrameworkState(engagementId, runId) as Promise<HostStageFrameworkStateResponse>),
    ]);
    if (!payload?.recovery) {
      setHostRunRecovery(null);
      setRecoveryNotice(`Recovery state is not available for ${runId}.`);
      return;
    }
    setHostRunRecovery(payload.recovery);
    if (stagePayload) {
      setHostStageState(stagePayload);
    }
    setRecoveryNotice(
      payload.recovery.session_available
        ? `Recovery loaded for ${runId}.`
        : `No SessionStore artifacts found yet for ${runId}; Host stage state is still derived from handoff/runtime events.`,
    );
  }

  async function loadAgentGuidanceContext() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.agentContext(currentEngagementId, {
      agent_role: selectedHostRunId ? "host_pentest" : "auto",
      asset_ids: selectedAssetIds,
      host_run_id: selectedHostRunId || null,
      explicit_goal: selectedHostRunId
        ? "Inspect the current Host Agent autonomy envelope and recovery/proof-loop guidance."
        : "Inspect the current Web/Supervisor autonomy envelope and next-stage guidance.",
      autonomy_mode_override: agentAutonomyOverride === "auto" ? null : agentAutonomyOverride,
      max_knowledge_hits: 5,
      max_skill_recommendations: 5,
      response_language: responseLanguage,
    })) as AgentContextResponse;
    setAgentContext(payload);
    setAgentToolCatalog(payload.tool_catalog);
    setAgentContextNotice(
      `Loaded ${payload.agent_role} guidance: ${payload.guidance_policy.autonomy_mode} / ${compact(payload.context_fingerprint, 16)}.`,
    );
  }

  async function readAgentResource(uri: string, mode: "head" | "tail" | "range" | "grep" | "jsonpath" | "full" = "head") {
    if (!currentEngagementId || !uri) {
      return;
    }
    setResourceReadBusyUri(`${mode}:${uri}`);
    try {
      const payload = (await api.readAgentResource(currentEngagementId, {
        actor_id: "operator",
        uri,
        mode,
        line_count: mode === "tail" ? 80 : 60,
        max_chars: 9000,
        reason: `web console inspect ${mode} slice for Agent context evidence`,
      })) as ToolResourceReadResponse;
      setResourceReadResult(payload);
      setAgentContextNotice(
        `Resource ${payload.status}: ${mode} ${compact(uri, 54)} / ${payload.returned_line_start || "-"}-${payload.returned_line_end || "-"} / ${payload.byte_count} bytes.`,
      );
    } finally {
      setResourceReadBusyUri("");
    }
  }

  async function dryRunAgentFrameworkGraph() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.dryRunEngagementAgentFrameworkGraph(currentEngagementId, {
      explicit_goal: agentFrameworkRunForm.explicitGoal.trim(),
      max_nodes: optionalInt(agentFrameworkRunForm.maxNodes) ?? 12,
      approved_interrupt_ids: splitListText(agentFrameworkRunForm.approvedInterruptIds),
      branch_id: agentFrameworkRunForm.branchId.trim(),
      require_langgraph: agentFrameworkRunForm.requireLangGraph,
      actor_id: "operator",
      reason: "web console requested engagement-backed Agent graph dry-run",
    })) as EngagementAgentGraphRunResponse;
    setLastAgentFrameworkRun(payload);
    setAgentFrameworkState(payload.state);
    setAgentFrameworkNotice(
      `Graph ${payload.graph_run.status}: ${payload.graph_run.final_state.current_node} / ${compact(payload.graph_run.final_state.next_action, 120)}.`,
    );
    await refreshEngagement(currentEngagementId, { silent: true });
  }

  async function runAgentFrameworkGraph() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.runEngagementAgentFrameworkGraph(currentEngagementId, {
      explicit_goal: agentFrameworkRunForm.explicitGoal.trim(),
      max_nodes: optionalInt(agentFrameworkRunForm.maxNodes) ?? 12,
      approved_interrupt_ids: splitListText(agentFrameworkRunForm.approvedInterruptIds),
      branch_id: agentFrameworkRunForm.branchId.trim(),
      require_langgraph: true,
      handler_mode: "production_plan",
      post_graph_dispatch: {
        enabled: agentFrameworkRunForm.runSafeWorkerLoop,
        dry_run: agentFrameworkRunForm.safeWorkerLoopDryRun,
        include_planned: agentFrameworkRunForm.safeWorkerLoopIncludePlanned,
        max_rounds: optionalInt(agentFrameworkRunForm.safeWorkerLoopRounds) ?? 3,
        max_tasks: optionalInt(agentFrameworkRunForm.safeWorkerLoopMaxTasks) ?? 4,
        reason: "web console requested safe worker loop after Agent graph production-plan run",
      },
      actor_id: "operator",
      reason: "web console requested engagement-backed Agent graph production-plan run",
    })) as EngagementAgentGraphRunResponse;
    setLastAgentFrameworkRun(payload);
    const postDispatch = payload.post_graph_dispatch;
    setAgentFrameworkState(postDispatch?.state_after_dispatch || payload.state);
    const postDispatchSummary = postDispatch?.skipped
      ? ` Post-dispatch skipped: ${postDispatch.skipped_reason || "not available"}.`
      : postDispatch?.loop
        ? ` Safe loop ${postDispatch.loop.stop_reason}: ${postDispatch.loop.metrics.executed_task_count || 0} task(s), ${postDispatch.loop.metrics.round_count || 0} round(s).`
        : "";
    const hostStageSummary = postDispatch?.host_stage_materializations?.length
      ? ` Host stage board ${postDispatch.host_stage_materializations.length} run(s), ${postDispatch.host_stage_materializations.reduce(
          (total, item) => total + item.created_task_ids.length + item.reused_task_ids.length,
          0,
        )} task ref(s).`
      : "";
    setAgentFrameworkNotice(
      `Production graph ${payload.graph_run.status}: ${payload.graph_run.final_state.current_node} / ${compact(
        payload.graph_run.final_state.next_action,
        120,
      )}.${postDispatchSummary}${hostStageSummary}`,
    );
    await refreshEngagement(currentEngagementId, { silent: true });
  }

  async function inspectAgentToolCatalog() {
    const request = {
      agent_role: selectedHostRunId ? "host_pentest" : "auto",
      asset_ids: selectedAssetIds,
      host_run_id: selectedHostRunId || null,
      autonomy_mode_override: agentAutonomyOverride === "auto" ? null : agentAutonomyOverride,
      max_tools: 32,
      include_hidden: false,
      include_unregistered: true,
    };
    const payload = currentEngagementId
      ? ((await api.inspectEngagementAgentTools(currentEngagementId, request)) as AgentToolCapabilityCatalog)
      : ((await api.inspectAgentTools({
          ...request,
          current_phase: flowState?.current_phase || "report",
        })) as AgentToolCapabilityCatalog);
    setAgentToolCatalog(payload);
    setAgentContextNotice(
      `Tool catalog refreshed: ${payload.callable_tools.length} callable / ${payload.unavailable_tools.length} missing.`,
    );
  }

  async function evaluateAgentProposal() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.evaluateAgentProposal(currentEngagementId, {
      agent_role: selectedHostRunId ? "host_pentest" : "auto",
      asset_ids: selectedAssetIds,
      host_run_id: selectedHostRunId || null,
      autonomy_mode_override: agentAutonomyOverride === "auto" ? null : agentAutonomyOverride,
      description: `Operator pre-flight: ${proposalForm.toolName || proposalForm.toolGroup || "proposed action"}`,
      tool_group: proposalForm.toolGroup,
      tool_name: proposalForm.toolName || null,
      target_asset_id: selectedAssetIds.length === 1 ? selectedAssetIds[0] : null,
      target_value: proposalForm.targetValue || null,
      intended_transition: proposalForm.intendedTransition || null,
      risk_tags: csv(proposalForm.riskTags),
      evidence_refs: [],
      requires_target_facing_execution: proposalForm.requiresTargetFacingExecution,
      uses_credentials: proposalForm.usesCredentials,
      may_create_impact: proposalForm.mayCreateImpact,
      scope_expansion_requested: proposalForm.scopeExpansionRequested,
      claim_level: proposalForm.claimLevel,
    })) as AgentProposalEvaluationResponse;
    setProposalEvaluation(payload);
    setAgentContextNotice(
      `Proposal ${payload.decision}: ${payload.action_cue} / ${payload.autonomy_mode} / ${compact(payload.agent_context_fingerprint, 16)}.`,
    );
  }

  function runtimeTaskCreateRequest(): AgentRuntimeTaskCreateRequest {
    return {
      agent_role: runtimeTaskDraft.agentRole as AgentRuntimeTaskCreateRequest["agent_role"],
      title: runtimeTaskDraft.title.trim(),
      objective: runtimeTaskDraft.objective.trim(),
      phase: flowState?.current_phase || agentRuntime?.current_phase || null,
      worker_kind: (runtimeTaskDraft.workerKind.trim() || null) as AgentRuntimeTaskCreateRequest["worker_kind"],
      parent_task_id: runtimeTaskDraft.parentTaskId.trim() || null,
      depends_on_task_ids: splitListText(runtimeTaskDraft.dependsOnTaskIds),
      target_asset_ids: runtimeTaskDraft.targetAssetIds.trim() ? splitListText(runtimeTaskDraft.targetAssetIds) : selectedAssetIds,
      host_run_id: runtimeTaskDraft.hostRunId.trim() || selectedHostRunId || null,
      context_fingerprint: runtimeTaskDraft.contextFingerprint.trim(),
      priority: optionalInt(runtimeTaskDraft.priority) ?? 50,
      actor_id: "operator",
      metadata: {
        draft_source: "react_console",
        summary: runtimeTaskSummary(selectedRuntimeTask),
      },
    };
  }

  function runtimeTaskUpdateRequest(statusOverride?: string | null): AgentRuntimeTaskUpdateRequest {
    return {
      status: statusOverride ?? (runtimeTaskUpdate.status || null),
      summary: runtimeTaskUpdate.summary.trim(),
      next_action: runtimeTaskUpdate.nextAction.trim(),
      blockers: splitListText(runtimeTaskUpdate.blockers),
      evidence_refs: splitListText(runtimeTaskUpdate.evidenceRefs),
      context_fingerprint: runtimeTaskUpdate.contextFingerprint.trim(),
      actor_id: "operator",
      metadata: {
        summary: runtimeTaskUpdate.summary.trim(),
      },
    };
  }

  function focusRuntimeTask(task: AgentRuntimeTask) {
    setSelectedRuntimeTaskId(task.task_id);
    setRuntimeTaskDraft((current) => ({
      ...current,
      agentRole: task.agent_role,
      workerKind: task.worker_kind,
      priority: String(task.priority),
      parentTaskId: task.task_id,
      dependsOnTaskIds: task.depends_on_task_ids.join(", "),
      targetAssetIds: task.target_asset_ids.join(", "),
      hostRunId: task.host_run_id || current.hostRunId,
      contextFingerprint: task.context_fingerprint,
    }));
    setRuntimeTaskUpdate({
      status: task.status,
      summary: runtimeTaskSummary(task),
      nextAction: task.next_action,
      blockers: task.blockers.join(", "),
      evidenceRefs: task.evidence_refs.join(", "),
      contextFingerprint: task.context_fingerprint,
    });
    setRuntimeLeaseForm((current) => ({
      ...current,
      holderId: task.lease?.holder_id || current.holderId,
      workerId: task.lease?.worker_id || task.worker_kind,
      ttlSeconds: task.lease ? String(Math.max(30, Math.round((new Date(task.lease.expires_at).getTime() - new Date(task.lease.heartbeat_at).getTime()) / 1000) || 1800)) : current.ttlSeconds,
      note: task.lease?.release_reason || current.note,
      releaseStatus: task.status,
      reapReason: task.lease?.release_reason || current.reapReason,
      branchTitle: `Retry: ${task.title}`,
      branchReason: task.next_action || current.branchReason,
    }));
    setRuntimeNotice(`Loaded ${compact(task.task_id, 24)} into the task editor.`);
  }

  function resetRuntimeTaskDraft() {
    setRuntimeTaskDraft({
      agentRole: selectedRuntimeTask?.agent_role || "web_asset_intelligence",
      title: "Review current Web surface",
      objective: "Turn the latest Web surface into a bounded next step.",
      workerKind: selectedRuntimeTask?.worker_kind || "",
      priority: String(selectedRuntimeTask?.priority || 70),
      parentTaskId: selectedRuntimeTask?.task_id || "",
      dependsOnTaskIds: "",
      targetAssetIds: selectedAssetIds.join(", "),
      hostRunId: selectedHostRunId || "",
      contextFingerprint: selectedRuntimeTask?.context_fingerprint || "",
    });
    setRuntimeNotice("Draft reset from the current selection.");
  }

  function runtimePlanRequest(): AgentRuntimePlanRequest {
    return {
      actor_id: "operator",
      include_supervisor: runtimePlanForm.includeSupervisor,
      include_completed: runtimePlanForm.includeCompleted,
      worker_kinds: splitListText(runtimePlanForm.workerKinds),
      max_tasks: optionalInt(runtimePlanForm.maxTasks) ?? 12,
      reason: runtimePlanForm.reason.trim() || "materialize current runtime worker plan",
    };
  }

  function runtimeClaimRequest(): AgentRuntimeTaskClaimRequest {
    return {
      actor_id: "operator",
      agent_role: runtimeClaimForm.agentRole === "auto" ? null : runtimeClaimForm.agentRole,
      worker_kind: runtimeClaimForm.workerKind.trim() || null,
      worker_id: runtimeClaimForm.workerId.trim(),
      holder_id: runtimeClaimForm.holderId.trim() || "operator",
      ttl_seconds: optionalInt(runtimeClaimForm.ttlSeconds) ?? 1800,
      target_asset_ids: runtimeClaimForm.targetAssetIds.trim() ? splitListText(runtimeClaimForm.targetAssetIds) : selectedAssetIds,
      host_run_id: runtimeClaimForm.hostRunId.trim() || selectedHostRunId || null,
      include_planned: runtimeClaimForm.includePlanned,
      include_waiting_user: runtimeClaimForm.includeWaitingUser,
      note: runtimeClaimForm.note.trim() || "claim next runtime task",
    };
  }

  function runtimeSchedulerTickRequest(): AgentRuntimeSchedulerTickRequest {
    return {
      actor_id: "runtime_scheduler",
      ensure_plan_materialized: runtimeSchedulerForm.ensurePlanMaterialized,
      include_supervisor: runtimeSchedulerForm.includeSupervisor,
      include_completed: runtimeSchedulerForm.includeCompleted,
      include_planned: runtimeSchedulerForm.includePlanned,
      include_waiting_user: runtimeSchedulerForm.includeWaitingUser,
      agent_roles: splitListText(runtimeSchedulerForm.agentRoles),
      worker_kinds: splitListText(runtimeSchedulerForm.workerKinds),
      target_asset_ids: runtimeSchedulerForm.targetAssetIds.trim()
        ? splitListText(runtimeSchedulerForm.targetAssetIds)
        : selectedAssetIds,
      host_run_id: runtimeSchedulerForm.hostRunId.trim() || selectedHostRunId || null,
      max_claims: optionalInt(runtimeSchedulerForm.maxClaims) ?? 4,
      max_active_leases: optionalInt(runtimeSchedulerForm.maxActiveLeases) ?? 8,
      per_role_limit: parseNumberRecord(runtimeSchedulerForm.perRoleLimitJson),
      ttl_seconds: optionalInt(runtimeSchedulerForm.ttlSeconds) ?? 1800,
      holder_prefix: runtimeSchedulerForm.holderPrefix.trim() || "worker",
      worker_id_prefix: runtimeSchedulerForm.workerIdPrefix.trim() || "worker",
      reason: runtimeSchedulerForm.reason.trim() || "scheduler tick",
    };
  }

  function runtimeDispatchRequest(): AgentRuntimeDispatchRequest {
    return {
      actor_id: "runtime_dispatcher",
      ensure_plan_materialized: runtimeDispatchForm.ensurePlanMaterialized,
      include_planned: runtimeDispatchForm.includePlanned,
      include_waiting_user: runtimeDispatchForm.includeWaitingUser,
      include_completed: runtimeDispatchForm.includeCompleted,
      agent_roles: splitListText(runtimeDispatchForm.agentRoles),
      worker_kinds: splitListText(runtimeDispatchForm.workerKinds),
      target_asset_ids: runtimeDispatchForm.targetAssetIds.trim()
        ? splitListText(runtimeDispatchForm.targetAssetIds)
        : selectedAssetIds,
      host_run_id: runtimeDispatchForm.hostRunId.trim() || selectedHostRunId || null,
      max_tasks: optionalInt(runtimeDispatchForm.maxTasks) ?? 2,
      max_active_leases: optionalInt(runtimeDispatchForm.maxActiveLeases) ?? 4,
      per_role_limit: parseNumberRecord(runtimeDispatchForm.perRoleLimitJson),
      ttl_seconds: optionalInt(runtimeDispatchForm.ttlSeconds) ?? 1800,
      holder_prefix: runtimeDispatchForm.holderPrefix.trim() || "dispatcher",
      worker_id_prefix: runtimeDispatchForm.workerIdPrefix.trim() || "dispatcher",
      dry_run: runtimeDispatchForm.dryRun,
      ingest_passive_candidates: runtimeDispatchForm.ingestPassiveCandidates,
      reason: runtimeDispatchForm.reason.trim() || "dispatch safe runtime workers",
    };
  }

  function runtimeDispatchLoopRequest(): AgentRuntimeDispatchLoopRequest {
    return {
      actor_id: "runtime_dispatcher",
      dispatch: runtimeDispatchRequest(),
      max_rounds: optionalInt(runtimeDispatchForm.loopMaxRounds) ?? 3,
      stop_on_no_claims: runtimeDispatchForm.loopStopOnNoClaims,
      stop_on_blocker: runtimeDispatchForm.loopStopOnBlocker,
      stop_on_waiting_user: runtimeDispatchForm.loopStopOnWaitingUser,
      stop_on_deferred: runtimeDispatchForm.loopStopOnDeferred,
      reason: runtimeDispatchForm.reason.trim() || "run bounded safe runtime dispatch loop",
    };
  }

  function runtimeWorkerPoolUpdateRequest(): AgentRuntimeWorkerPoolUpdateRequest {
    return {
      actor_id: "operator",
      enabled: runtimeWorkerPoolForm.enabled,
      paused: runtimeWorkerPoolForm.enabled ? runtimeWorkerPoolForm.paused : true,
      dispatch: runtimeDispatchRequest(),
      max_rounds: optionalInt(runtimeDispatchForm.loopMaxRounds) ?? 3,
      stop_on_no_claims: runtimeDispatchForm.loopStopOnNoClaims,
      stop_on_blocker: runtimeDispatchForm.loopStopOnBlocker,
      stop_on_waiting_user: runtimeDispatchForm.loopStopOnWaitingUser,
      stop_on_deferred: runtimeDispatchForm.loopStopOnDeferred,
      tick_interval_seconds: optionalInt(runtimeWorkerPoolForm.tickIntervalSeconds) ?? 10,
      notes: runtimeWorkerPoolForm.notes.trim(),
      reason: runtimeWorkerPoolForm.enabled
        ? runtimeWorkerPoolForm.paused
          ? "pause runtime worker pool"
          : "enable runtime worker pool"
        : "disable runtime worker pool",
    };
  }

  function workerPoolServicePreflightRequest(): WorkerPoolServicePreflightRequest {
    return {
      repo_root: blankToNull(workerPoolPreflightForm.repoRoot),
      home_dir: blankToNull(workerPoolPreflightForm.homeDir),
      python_bin: blankToNull(workerPoolPreflightForm.pythonBin),
      control_plane_url: workerPoolPreflightForm.controlPlaneUrl.trim() || "http://127.0.0.1:8765",
      stale_after_seconds: optionalInt(workerPoolPreflightForm.staleAfterSeconds) ?? 120,
      require_online_runner: workerPoolPreflightForm.requireOnlineRunner,
      check_systemd: workerPoolPreflightForm.checkSystemd,
    };
  }

  async function materializeAgentRuntimePlan() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.materializeAgentRuntimePlan(
      currentEngagementId,
      runtimePlanRequest(),
    )) as AgentRuntimePlanResponse;
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(
      `Materialized ${payload.created_task_ids.length} task(s) from ${compact(payload.plan_id, 24)}; skipped ${payload.skipped_task_ids.length}.`,
    );
    if (payload.created_task_ids.length) {
      setSelectedRuntimeTaskId(payload.created_task_ids[0]);
    }
    setNotice(`Runtime worker plan materialized for ${currentEngagementId}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function tickAgentRuntimeScheduler() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.tickAgentRuntimeScheduler(
      currentEngagementId,
      runtimeSchedulerTickRequest(),
    )) as AgentRuntimeSchedulerTickResponse;
    setAgentRuntime(payload.snapshot);
    if (payload.assignments.length) {
      setSelectedRuntimeTaskId(payload.assignments[0].task_id);
    }
    setRuntimeNotice(
      `Scheduler ${compact(payload.tick_id, 24)} assigned ${payload.assignments.length} task(s), materialized ${payload.materialized_task_ids.length}.`,
    );
    setNotice(`Runtime scheduler tick assigned ${payload.assignments.length} task(s).`);
    await refreshEngagement(currentEngagementId);
  }

  async function dispatchAgentRuntimeTasks() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.dispatchAgentRuntimeTasks(
      currentEngagementId,
      runtimeDispatchRequest(),
    )) as AgentRuntimeDispatchResponse;
    setAgentRuntime(payload.snapshot);
    setLastRuntimeDispatch(payload);
    if (payload.task_results.length) {
      setSelectedRuntimeTaskId(payload.task_results[0].task_id);
    }
    setRuntimeNotice(
      `Dispatch ${compact(payload.dispatch_id, 24)} executed ${payload.executed_task_ids.length}/${payload.claimed_task_ids.length} claimed task(s).`,
    );
    setNotice(`Runtime dispatcher executed ${payload.executed_task_ids.length} safe worker task(s).`);
    await refreshEngagement(currentEngagementId);
  }

  async function dispatchAgentRuntimeLoop() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.dispatchAgentRuntimeLoop(
      currentEngagementId,
      runtimeDispatchLoopRequest(),
    )) as AgentRuntimeDispatchLoopResponse;
    setAgentRuntime(payload.snapshot);
    setLastRuntimeDispatchLoop(payload);
    const firstResult = payload.dispatches.find((dispatch) => dispatch.task_results.length)?.task_results[0];
    if (firstResult) {
      setSelectedRuntimeTaskId(firstResult.task_id);
    }
    setRuntimeNotice(
      `Safe loop ${compact(payload.loop_id, 24)} stopped at ${payload.stop_reason}; rounds ${payload.dispatches.length}, executed ${String(payload.metrics.executed_task_count || 0)} task(s).`,
    );
    setNotice(`Runtime safe loop stopped at ${payload.stop_reason}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function updateRuntimeWorkerPool() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.updateAgentRuntimeWorkerPool(
      currentEngagementId,
      runtimeWorkerPoolUpdateRequest(),
    )) as AgentRuntimeWorkerPoolUpdateResponse;
    setRuntimeWorkerPool(payload);
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(`Worker pool policy saved as ${payload.desired_state}.`);
    setNotice(`Runtime worker pool is ${payload.desired_state}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function tickRuntimeWorkerPool() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.tickAgentRuntimeWorkerPool(currentEngagementId, {
      actor_id: "worker_pool",
      force: runtimeWorkerPoolForm.forceTick,
      reason: runtimeWorkerPoolForm.forceTick ? "forced manual worker-pool tick" : "manual worker-pool tick",
    })) as AgentRuntimeWorkerPoolTickResponse;
    setLastRuntimeWorkerPoolTick(payload);
    setRuntimeWorkerPool(payload.status);
    setAgentRuntime(payload.status.snapshot);
    if (payload.loop) {
      setLastRuntimeDispatchLoop(payload.loop);
    }
    setRuntimeNotice(
      payload.executed
        ? `Worker pool tick ${compact(payload.tick_id, 24)} executed and stopped at ${payload.loop?.stop_reason || "completed"}.`
        : `Worker pool tick ${compact(payload.tick_id, 24)} skipped: ${payload.skipped_reason}.`,
    );
    setNotice(payload.executed ? "Worker pool tick executed." : `Worker pool tick skipped: ${payload.skipped_reason}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function runWorkerPoolServicePreflight() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.workerPoolServicePreflight(
      currentEngagementId,
      workerPoolServicePreflightRequest(),
    )) as WorkerPoolServicePreflightSummary;
    setWorkerPoolServicePreflight(payload);
    setRuntimeNotice(
      `Worker pool service preflight is ${payload.overall_status}; service start=${String(
        payload.ready_for_service_start,
      )}, background=${String(payload.ready_for_background_execution)}.`,
    );
    setNotice(`Worker pool service preflight: ${payload.overall_status}.`);
  }

  async function claimNextAgentRuntimeTask() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.claimNextAgentRuntimeTask(
      currentEngagementId,
      runtimeClaimRequest(),
    )) as AgentRuntimeTaskClaimResponse;
    setAgentRuntime(payload.snapshot);
    if (payload.claimed && payload.task) {
      setSelectedRuntimeTaskId(payload.task.task_id);
      setRuntimeNotice(
        `Claimed ${compact(payload.task.task_id, 24)} for ${payload.task.worker_kind}; lease ${payload.task.lease?.lease_id || "created"}.`,
      );
      setNotice(`Claimed runtime task ${payload.task.task_id}.`);
    } else {
      setRuntimeNotice(`No task claimed: ${payload.reason}; skipped ${payload.skipped_task_ids.length}.`);
      setNotice("No matching runtime task was ready to claim.");
    }
    await refreshEngagement(currentEngagementId);
  }

  async function createAgentRuntimeTask() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.createAgentRuntimeTask(currentEngagementId, runtimeTaskCreateRequest())) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeTaskUpdate({
      status: payload.task.status,
      summary: runtimeTaskSummary(payload.task),
      nextAction: payload.task.next_action,
      blockers: payload.task.blockers.join(", "),
      evidenceRefs: payload.task.evidence_refs.join(", "),
      contextFingerprint: payload.task.context_fingerprint,
    });
    setRuntimeNotice(`Created runtime task ${compact(payload.task.task_id, 24)} for ${payload.task.agent_role}.`);
    setNotice(`Created runtime task ${payload.task.task_id}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function updateAgentRuntimeTask(taskId = selectedRuntimeTaskId, statusOverride?: string | null) {
    if (!currentEngagementId || !taskId) {
      throw new Error("Select a runtime task first.");
    }
    const payload = (await api.updateAgentRuntimeTask(
      currentEngagementId,
      taskId,
      runtimeTaskUpdateRequest(statusOverride),
    )) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeTaskUpdate({
      status: payload.task.status,
      summary: runtimeTaskSummary(payload.task),
      nextAction: payload.task.next_action,
      blockers: payload.task.blockers.join(", "),
      evidenceRefs: payload.task.evidence_refs.join(", "),
      contextFingerprint: payload.task.context_fingerprint,
    });
    setRuntimeNotice(`Updated runtime task ${compact(payload.task.task_id, 24)} → ${payload.task.status}.`);
    setNotice(`Updated runtime task ${payload.task.task_id}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function updateSelectedRuntimeTaskStatus(status: string) {
    await updateAgentRuntimeTask(selectedRuntimeTaskId, status);
  }

  function requireSelectedRuntimeTask(): AgentRuntimeTask {
    if (!selectedRuntimeTask) {
      throw new Error("Select a runtime task first.");
    }
    return selectedRuntimeTask;
  }

  async function leaseSelectedRuntimeTask() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const task = requireSelectedRuntimeTask();
    const body: AgentRuntimeTaskLeaseRequest = {
      holder_id: runtimeLeaseForm.holderId.trim() || "operator",
      worker_id: runtimeLeaseForm.workerId.trim() || task.worker_kind,
      ttl_seconds: optionalInt(runtimeLeaseForm.ttlSeconds) ?? 1800,
      actor_id: "operator",
      note: runtimeLeaseForm.note.trim(),
    };
    const payload = (await api.leaseAgentRuntimeTask(currentEngagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeNotice(`Leased ${compact(payload.task.task_id, 24)} to ${payload.task.lease?.holder_id || body.holder_id}.`);
    setNotice("Runtime task lease acquired.");
    await refreshEngagement(currentEngagementId);
  }

  async function heartbeatSelectedRuntimeTask() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const task = requireSelectedRuntimeTask();
    if (!task.lease?.lease_id) {
      throw new Error("Selected task has no active lease.");
    }
    const body: AgentRuntimeTaskHeartbeatRequest = {
      lease_id: task.lease.lease_id,
      holder_id: runtimeLeaseForm.holderId.trim() || task.lease.holder_id,
      ttl_seconds: optionalInt(runtimeLeaseForm.ttlSeconds) ?? 1800,
      actor_id: "operator",
      message: runtimeLeaseForm.heartbeatMessage.trim(),
    };
    const payload = (await api.heartbeatAgentRuntimeTask(currentEngagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(`Heartbeat accepted for ${compact(task.task_id, 24)}.`);
    setNotice("Runtime task heartbeat recorded.");
    await refreshEngagement(currentEngagementId);
  }

  async function releaseSelectedRuntimeTask() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const task = requireSelectedRuntimeTask();
    const body: AgentRuntimeTaskReleaseRequest = {
      lease_id: task.lease?.lease_id || "",
      status: runtimeLeaseForm.releaseStatus,
      actor_id: "operator",
      reason: runtimeLeaseForm.releaseReason.trim(),
      metadata: { released_from_web: true },
    };
    const payload = (await api.releaseAgentRuntimeTask(currentEngagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(`Released ${compact(task.task_id, 24)} as ${payload.task.status}.`);
    setNotice("Runtime task lease released.");
    await refreshEngagement(currentEngagementId);
  }

  async function cancelSelectedRuntimeTask() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const task = requireSelectedRuntimeTask();
    const body: AgentRuntimeTaskCancelRequest = {
      actor_id: "operator",
      reason:
        runtimeLeaseForm.releaseReason.trim() ||
        runtimeLeaseForm.branchReason.trim() ||
        "operator cancelled runtime task from Web console",
      metadata: { cancelled_from_web: true },
    };
    const payload = (await api.cancelAgentRuntimeTask(currentEngagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeNotice(`Cancelled ${compact(task.task_id, 24)} and released any active lease.`);
    setNotice("Runtime task cancelled.");
    await refreshEngagement(currentEngagementId);
  }

  function runtimeWorkerReportRequest(task: AgentRuntimeTask): AgentRuntimeWorkerReportRequest {
    return {
      lease_id: task.lease?.lease_id || "",
      worker_id: task.lease?.worker_id || runtimeLeaseForm.workerId.trim() || task.worker_kind,
      holder_id: task.lease?.holder_id || runtimeLeaseForm.holderId.trim() || "operator",
      status: runtimeWorkerReportForm.status,
      summary: runtimeWorkerReportForm.summary.trim(),
      next_action: runtimeWorkerReportForm.nextAction.trim(),
      blockers: splitListText(runtimeWorkerReportForm.blockers),
      evidence_refs: splitListText(runtimeWorkerReportForm.evidenceRefs),
      artifact_refs: splitListText(runtimeWorkerReportForm.artifactRefs),
      metrics: parseScalarRecord(runtimeWorkerReportForm.metricsJson),
      release_lease: runtimeWorkerReportForm.releaseLease,
      actor_id: task.lease?.holder_id || "worker",
      metadata: {
        reported_from_web: true,
      },
    };
  }

  async function reportSelectedRuntimeWorkerResult() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const task = requireSelectedRuntimeTask();
    const payload = (await api.reportAgentRuntimeWorkerResult(
      currentEngagementId,
      task.task_id,
      runtimeWorkerReportRequest(task),
    )) as AgentRuntimeWorkerReportResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeNotice(`Worker report ${compact(payload.report_id, 24)} saved; task is ${payload.task.status}.`);
    setNotice(`Runtime worker report saved for ${payload.task.task_id}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function branchSelectedRuntimeTask() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const task = requireSelectedRuntimeTask();
    const body: AgentRuntimeTaskRetryRequest = {
      branch_mode: runtimeLeaseForm.branchMode as AgentRuntimeTaskRetryRequest["branch_mode"],
      status: "ready",
      title: runtimeLeaseForm.branchTitle.trim(),
      reason: runtimeLeaseForm.branchReason.trim() || runtimeLeaseForm.releaseReason.trim(),
      actor_id: "operator",
      metadata: { created_from_web: true },
    };
    const payload = (await api.retryAgentRuntimeTask(currentEngagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setSelectedRuntimeSessionId(payload.task.session_id);
    focusRuntimeTask(payload.task);
    setRuntimeNotice(`Created ${body.branch_mode} branch ${compact(payload.task.task_id, 24)}.`);
    setNotice("Runtime branch task created.");
    await refreshEngagement(currentEngagementId);
  }

  function requireSelectedRuntimeSession() {
    if (!selectedRuntimeSession) {
      throw new Error("Select a runtime session first.");
    }
    return selectedRuntimeSession;
  }

  function runtimeSessionControlRequest(
    action: "pause" | "continue" | "fork",
    sourceTaskIdOverride = "",
  ): AgentRuntimeSessionControlRequest {
    const sourceTaskId =
      action === "fork" ? sourceTaskIdOverride || selectedRuntimeTask?.task_id || selectedRuntimeSession?.root_task_id || "" : "";
    return {
      actor_id: "operator",
      reason:
        runtimeSessionForm.reason.trim() ||
        (action === "pause"
          ? "operator paused runtime session from Web console"
          : action === "continue"
            ? "operator continued runtime session from Web console"
            : "operator forked runtime session from Web console"),
      include_child_tasks: runtimeSessionForm.includeChildTasks,
      source_task_id: sourceTaskId || undefined,
      worker_pool_control: runtimeSessionForm.workerPoolControl as AgentRuntimeSessionControlRequest["worker_pool_control"],
      metadata: {
        controlled_from_web: true,
        control_action: action,
        source_task_id: sourceTaskId || undefined,
      },
    };
  }

  async function controlSelectedRuntimeSession(action: "pause" | "continue" | "fork", sourceTaskIdOverride = "") {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const session = requireSelectedRuntimeSession();
    const body = runtimeSessionControlRequest(action, sourceTaskIdOverride);
    const call =
      action === "pause"
        ? api.pauseAgentRuntimeSession
        : action === "continue"
          ? api.continueAgentRuntimeSession
          : api.forkAgentRuntimeSession;
    const payload = (await call(currentEngagementId, session.session_id, body)) as AgentRuntimeSessionMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeSessionId(payload.session.session_id);
    setSelectedRuntimeTaskId(payload.session.root_task_id);
    if (payload.worker_pool_status) {
      setRuntimeWorkerPool(payload.worker_pool_status);
    }
    setRuntimeNotice(
      `${action} session ${compact(payload.session.session_id, 24)}; affected ${payload.affected_task_ids.length} task(s).`,
    );
    setNotice(`Runtime session ${action} completed.`);
    await refreshEngagement(currentEngagementId);
  }

  async function reapExpiredRuntimeLeases() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const body: AgentRuntimeLeaseSweepRequest = {
      actor_id: "operator",
      reason: runtimeLeaseForm.reapReason.trim() || "lease expired without heartbeat",
    };
    const payload = (await api.reapExpiredAgentRuntimeLeases(currentEngagementId, body)) as AgentRuntimeLeaseSweepResponse;
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(`Reaped ${payload.expired_task_ids.length} expired lease(s).`);
    setNotice("Expired runtime leases reaped.");
    await refreshEngagement(currentEngagementId);
  }

  function memoryQueryRequest(): ConversationMemoryQuery {
    const resolvedRole = memoryForm.agentRole === "auto" ? (selectedHostRunId ? "host_pentest" : "auto") : memoryForm.agentRole;
    return {
      agent_role: resolvedRole,
      query: memoryForm.query.trim(),
      asset_ids: selectedAssetIds,
      host_run_id: selectedHostRunId || null,
      tags: splitListText(memoryForm.tags),
      max_items: optionalInt(memoryForm.maxItems) ?? 32,
      max_memory_tokens: optionalInt(memoryForm.maxMemoryTokens) ?? 6000,
      include_deferred: memoryForm.includeDeferred,
      include_annotations: true,
    };
  }

  function selectMemoryItem(item: ConversationMemoryItem) {
    setSelectedMemoryId(item.memory_id);
    setMemoryForm((current) => ({
      ...current,
      note: item.summary,
      label: item.priority === "pinned" ? "pinned_memory" : item.priority === "hot" ? "hot_memory" : current.label,
    }));
    setMemoryNotice(`Loaded ${compact(item.memory_id, 24)} into the memory editor.`);
  }

  async function queryConversationMemory() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.queryConversationMemory(currentEngagementId, memoryQueryRequest())) as ConversationMemorySnapshot;
    setConversationMemory(payload);
    setMemoryNotice(
      `Memory query returned ${payload.metrics.retained_item_count || 0} retained item(s) / ${payload.metrics.deferred_item_count || 0} deferred.`,
    );
    setNotice("Conversation memory refreshed.");
  }

  async function annotateConversationMemory() {
    if (!currentEngagementId || !selectedMemoryItem) {
      throw new Error("Select a conversation memory item first.");
    }
    const body = {
      source_memory_id: selectedMemoryItem.memory_id,
      source_event_id: selectedMemoryItem.source_event_id,
      actor_id: "operator",
      label: memoryForm.label.trim() || "operator_note",
      note: memoryForm.note.trim(),
      priority_override: memoryForm.priorityOverride || null,
      pin: memoryForm.pin,
      tags: splitListText(memoryForm.tags),
    } as const;
    const payload = (await api.annotateConversationMemory(currentEngagementId, body)) as ConversationMemoryMutationResponse;
    setConversationMemory(payload.snapshot);
    setMemoryNotice(`Annotated ${compact(payload.annotation.source_memory_id, 24)} as ${payload.annotation.label}.`);
    setNotice(`Conversation memory annotated for ${selectedMemoryItem.memory_id}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function refreshConversationMemory() {
    if (!currentEngagementId) {
      return;
    }
    const payload = (await api.conversationMemory(currentEngagementId)) as ConversationMemorySnapshot;
    setConversationMemory(payload);
    setMemoryNotice(`Conversation memory refreshed: ${payload.metrics.retained_item_count || 0} retained item(s).`);
  }

  async function runOfflineFlowEval() {
    const rootDomain = csv(engagementForm.rootDomains)[0] || "example.test";
    const subdomains = assetForm.assetType === "subdomain" && assetForm.value.trim() ? [assetForm.value.trim()] : [];
    const payload = (await api.runFlowEval({
      scenario: "domain_to_host_handoff_dry_run",
      root_domain: rootDomain,
      discovered_subdomains: subdomains,
      risk_mode: engagementForm.riskMode,
      include_katana: probeForm.includeKatana,
      include_nuclei_safe: probeForm.includeNucleiSafe,
      include_naabu: probeForm.includeNaabu,
      include_nmap: probeForm.includeNmap,
    })) as FlowEvalResponse;
    setFlowEval(payload);
    setNotice(
      `Offline flow eval ${payload.status}: ${payload.metrics.step_count || 0} step(s), ${
        payload.metrics.assertion_count || 0
      } assertion(s).`,
    );
  }

  async function loadHostEvidenceSyncDetail(engagementId = currentEngagementId, syncId = selectedHostEvidenceSyncId) {
    if (!engagementId || !syncId) {
      setSelectedHostEvidenceSyncDetail(null);
      return;
    }
    const payload = await safe(api.hostEvidenceSyncDetail(engagementId, syncId) as Promise<HostRunEvidenceSyncResponse>);
    setSelectedHostEvidenceSyncDetail(payload);
  }

  async function syncHostRunEvidence() {
    if (!currentEngagementId || !selectedHostRunId) {
      throw new Error("Select a Host run first.");
    }
    const payload = (await api.syncHostRunEvidence(currentEngagementId, selectedHostRunId, {
      actor_id: "operator",
    })) as HostRunEvidenceSyncResponse;
    setHostRunRecovery(payload.recovery);
    setSelectedHostEvidenceSyncDetail(payload);
    setSelectedHostEvidenceSyncId(payload.sync.sync_id);
    setHostEvidenceSyncs((current) => {
      const merged = [payload.sync, ...current];
      const seen = new Set<string>();
      return merged.filter((sync) => {
        if (seen.has(sync.sync_id)) {
          return false;
        }
        seen.add(sync.sync_id);
        return true;
      });
    });
    setEvents((current) => {
      if (current.some((event) => event.event_id === payload.event.event_id)) {
        return current;
      }
      return [...current, payload.event];
    });
    setEvidenceRefs((current) => {
      const merged = [...payload.sync.evidence_refs, ...current];
      const seen = new Set<string>();
      return merged.filter((ref) => {
        if (seen.has(ref.evidence_id)) {
          return false;
        }
        seen.add(ref.evidence_id);
        return true;
      });
    });
    setRecoveryCheckpointInput("latest");
    setNotice(`Synced ${payload.sync.evidence_ref_count} evidence ref(s) for ${payload.host_run.run_id}.`);
    setRecoveryNotice(
      payload.sync.evidence_ref_count
        ? `Synced Host evidence for ${payload.host_run.run_id}.`
        : `No syncable evidence discovered for ${payload.host_run.run_id}.`,
    );
    await refreshGlobal();
    await refreshEngagement(currentEngagementId);
    await loadHostRunRecovery(currentEngagementId, selectedHostRunId);
  }

  async function prepareResumeHostRun() {
    if (!currentEngagementId || !selectedHostRunId) {
      throw new Error("Select a Host run first.");
    }
    const checkpoint = recoveryCheckpointInput.trim();
    const checkpointArg = checkpoint && checkpoint !== "latest" ? checkpoint : null;
    const payload = (await api.prepareResumeHostRun(currentEngagementId, selectedHostRunId, {
      actor_id: "operator",
      checkpoint: checkpointArg,
    })) as HostRunResumeResponse;
    setHostRuns((current) => current.map((run) => (run.run_id === payload.host_run.run_id ? payload.host_run : run)));
    setHostRunRecovery(payload.recovery);
    setRecoveryNotice(
      checkpointArg
        ? `Prepared resume for ${payload.host_run.run_id} from ${checkpointArg}.`
        : `Prepared resume for ${payload.host_run.run_id} from latest checkpoint.`,
    );
    setNotice(`Prepared resume for ${payload.host_run.run_id}.`);
    await refreshGlobal();
    await refreshEngagement(currentEngagementId);
  }

  async function afterMutation(message: string) {
    setNotice(message);
    await refreshGlobal();
    if (currentEngagementId) {
      await refreshEngagement(currentEngagementId);
      if (selectedHostRunId) {
        await loadHostRunRecovery(currentEngagementId, selectedHostRunId);
      }
    }
  }

  function operatorIntakePayload() {
    return {
      message: intakeForm.message,
      actor_id: "operator",
      engagement_id: blankToNull(intakeForm.engagementId),
      preferred_start_phase: intakeForm.preferredStartPhase,
      risk_mode: intakeForm.riskMode === "auto" ? null : intakeForm.riskMode,
      autonomy_mode: intakeForm.autonomyMode,
      knowledge_enabled: intakeForm.knowledgeEnabled,
      online_search: intakeForm.onlineSearch,
      skill_mode: intakeForm.skillMode,
      use_context_cache: intakeForm.useContextCache,
      max_knowledge_hits: 6,
      max_skill_recommendations: 6,
      response_language: responseLanguage,
    };
  }

  function applyIntakePlanToManualForm(plan: OperatorIntakePlan) {
    const request = plan.engagement_request as Record<string, unknown>;
    setEngagementForm((current) => ({
      ...current,
      engagementId: String(request.engagement_id || current.engagementId || ""),
      rootDomains: Array.isArray(request.root_domains) ? request.root_domains.join(", ") : current.rootDomains,
      cidrs: Array.isArray(request.cidrs) ? request.cidrs.join(", ") : current.cidrs,
      asns: Array.isArray(request.asns) ? request.asns.join(", ") : current.asns,
      riskMode: String(request.risk_mode || current.riskMode),
    }));
    const firstUrl = plan.initial_discoveries.find((item) => item.asset_type === "url");
    const firstService = plan.initial_discoveries.find((item) => item.asset_type === "service");
    const firstIp = plan.initial_discoveries.find((item) => item.asset_type === "ip");
    const firstManual = firstUrl || firstService || firstIp || plan.initial_discoveries[0];
    if (firstManual) {
      setAssetForm((current) => ({
        ...current,
        assetType: String(firstManual.asset_type || current.assetType),
        value: String(firstManual.value || current.value),
        riskFlag: Array.isArray(firstManual.risk_flags) ? firstManual.risk_flags.join(",") : current.riskFlag,
      }));
    }
  }

  async function planOperatorIntake() {
    const payload = (await api.planOperatorIntake(operatorIntakePayload())) as OperatorIntakePlan;
    setOperatorIntakePlan(payload);
    applyIntakePlanToManualForm(payload);
    setOperatorIntakeNotice(
      t("cockpit.planned", {
        phase: payload.start_phase,
        targets: payload.targets.length,
        seeds: payload.initial_discoveries.length,
      }),
    );
  }

  async function commitOperatorIntake() {
    const payload = (await api.commitOperatorIntake({
      ...operatorIntakePayload(),
      seed_candidate_assets: intakeForm.seedCandidateAssets,
      run_initial_discovery: false,
    })) as OperatorIntakeCommitResponse;
    setOperatorIntakePlan(payload.plan);
    setCurrentEngagementId(payload.engagement.engagement_id);
    setSelectedAssetIds(payload.ingestion?.assets?.map((asset) => asset.asset_id) || []);
    setOperatorIntakeHistory({
      engagement_id: payload.engagement.engagement_id,
      latest_plan: payload.plan,
      conversation_tail: [
        {
          turn_id: payload.event.event_id,
          role: "operator",
          event_type: payload.event.event_type,
          actor: payload.event.actor,
          summary: t("cockpit.committed", { goal: payload.plan.normalized_goal }),
          plan_id: payload.plan.plan_id,
          run_id: payload.event.run_id,
          payload_ref: `event:${payload.event.event_id}`,
          created_at: payload.event.created_at,
        },
      ],
      context_cache: {
        cache_key:
          String(payload.plan.runtime_config.cache_policy.context_cache_key || "") ||
          `intake:${payload.engagement.engagement_id}:${payload.plan.plan_id}`,
        enabled: payload.plan.runtime_config.use_context_cache,
        source_plan_id: payload.plan.plan_id,
        source_event_id: payload.event.event_id,
        source_message_hash: payload.plan.message_hash,
        start_phase_hint: String(payload.plan.agent_context_defaults.start_phase_hint || payload.plan.start_phase),
        token_policy: payload.plan.runtime_config.token_policy,
        cache_policy: payload.plan.runtime_config.cache_policy,
        reusable_summaries: [
          `Goal: ${payload.plan.normalized_goal}`,
          `Start phase: ${payload.plan.start_phase}; intent: ${payload.plan.inferred_intent}.`,
        ],
        invalidation_signals: ["No post-intake state changes detected; intake cache can be reused directly."],
      },
    });
    applyIntakePlanToManualForm(payload.plan);
    setOperatorIntakeNotice(
      `Committed ${payload.engagement.engagement_id}: ${payload.plan.start_phase}, ${
        payload.ingestion?.assets?.length || 0
      } candidate asset(s) seeded.`,
    );
    setNotice(`Created engagement ${payload.engagement.engagement_id} from Agent Cockpit intake.`);
    await refreshGlobal();
    await refreshEngagement(payload.engagement.engagement_id);
  }

  async function createEngagement() {
    const payload = (await api.createEngagement({
      engagement_id: engagementForm.engagementId || undefined,
      root_domains: csv(engagementForm.rootDomains),
      cidrs: csv(engagementForm.cidrs),
      asns: csv(engagementForm.asns),
      risk_mode: engagementForm.riskMode,
    })) as EngagementResponse;
    setCurrentEngagementId(payload.engagement_id);
    setNotice(`Created engagement ${payload.engagement_id}.`);
    await refreshGlobal();
    await refreshEngagement(payload.engagement_id);
  }

  async function selectExistingEngagement(engagementId: string) {
    if (!engagementId) {
      return;
    }
    const selected = engagements.find((engagement) => engagement.engagement_id === engagementId);
    setCurrentEngagementId(engagementId);
    setEngagementForm((current) => ({
      ...current,
      engagementId,
      rootDomains: selected
        ? selected.scope_snapshot.allowed_roots.filter((root) => !root.includes("/") && !root.toUpperCase().startsWith("AS")).join(", ")
        : current.rootDomains,
      cidrs: selected ? selected.scope_snapshot.allowed_roots.filter((root) => root.includes("/")).join(", ") : current.cidrs,
      asns: selected
        ? selected.scope_snapshot.allowed_roots.filter((root) => root.toUpperCase().startsWith("AS")).join(", ")
        : current.asns,
      riskMode: selected?.scope_snapshot.risk_mode || current.riskMode,
    }));
    setHandoffPreview(t("notice.handoff"));
    setSelectedHostRunId("");
    setHostRunRecovery(null);
    setRecoveryNotice("Loading Host run recovery state...");
    await refreshEngagement(engagementId);
  }

  async function adjustEngagementQuotas() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.adjustQuotas(currentEngagementId, {
      actor_id: "operator",
      reason: quotaForm.reason.trim() || "Operator adjusted active runtime quotas.",
      quotas: quotaPayloadFrom(quotaForm.quotas),
    })) as QuotaAdjustmentResponse;
    setQuotaState(payload);
    setQuotaForm((current) => ({ ...current, quotas: quotaFormFrom(payload.active_quotas) }));
    setNotice(`Adjusted active quotas for ${currentEngagementId}.`);
    await refreshEngagement(currentEngagementId);
  }

  async function saveModelProvider() {
    const payload = (await api.updateModelProvider({
      provider: modelForm.provider,
      backend: modelForm.backend,
      model: modelForm.model,
      base_url: modelForm.baseUrl || null,
      api_path: modelForm.apiPath || null,
      auth_env: modelForm.authEnv || null,
      api_key: modelForm.apiKey || null,
      actor_id: "operator",
    })) as ModelProviderStatusResponse;
    setModelProvider(payload.model_provider);
    setRoleProfiles(payload.role_profiles || []);
    setModelForm((current) => ({ ...current, apiKey: "" }));
    await refreshModelProviderCapabilities();
    setNotice("Saved model provider metadata and runtime secret.");
  }

  async function refreshModelProviderCapabilities() {
    const payload = (await api.modelProviderCapabilities()) as ModelProviderCapabilityCatalog;
    setModelProviderCapabilities(payload);
  }

  async function checkModelProvider(liveProbe = false) {
    const payload = (await api.checkModelProvider({
      role: selectedModelRole,
      live_probe: liveProbe,
      include_tools: true,
      actor_id: "operator",
    })) as ModelProviderCheckResponse;
    setModelProviderCheck(payload);
    setNotice(
      liveProbe
        ? `Model live probe ${payload.probe_status} for ${payload.capability.provider}/${payload.capability.model}.`
        : `Checked model capability for ${payload.capability.provider}/${payload.capability.model}.`,
    );
    await refreshModelProviderCapabilities();
  }

  function mcpConnectorUpdateRequest(): MCPConnectorUpdateRequest {
    const allowedRoles = splitListText(mcpConnectorForm.allowedAgentRoles);
    const invalidRoles = allowedRoles.filter((role) => !MCP_AGENT_ROLES.includes(role));
    if (invalidRoles.length) {
      throw new Error(`Unsupported MCP connector Agent role(s): ${invalidRoles.join(", ")}.`);
    }
    return {
      enabled: mcpConnectorForm.enabled,
      transport: mcpConnectorForm.transport === "http" ? "http" : "stdio",
      command: mcpConnectorForm.transport === "stdio" ? parseStringArrayJson(mcpConnectorForm.commandJson, "MCP command") : [],
      url: mcpConnectorForm.transport === "http" ? blankToNull(mcpConnectorForm.url) : null,
      allowed_agent_roles: allowedRoles,
      phases: splitListText(mcpConnectorForm.phases),
      risk_level: mcpConnectorForm.riskLevel === "high" || mcpConnectorForm.riskLevel === "medium" ? mcpConnectorForm.riskLevel : "low",
      prompt_hint: mcpConnectorForm.promptHint,
      notes: mcpConnectorForm.notes,
      expose_to_llm: mcpConnectorForm.exposeToLlm,
      require_schema_review: mcpConnectorForm.requireSchemaReview,
      schema_review_status: MCP_SCHEMA_REVIEW_STATUSES.includes(mcpConnectorForm.schemaReviewStatus)
        ? (mcpConnectorForm.schemaReviewStatus as MCPConnectorUpdateRequest["schema_review_status"])
        : "not_started",
      approved_tool_names: splitListText(mcpConnectorForm.approvedToolNames),
      actor_id: "operator",
      reason: "operator updated external MCP connector from Web console",
    };
  }

  async function saveMcpConnector() {
    const serverId = mcpConnectorForm.serverId.trim();
    if (!serverId) {
      throw new Error("MCP connector id is required.");
    }
    const payload = (await api.updateMcpConnector(serverId, mcpConnectorUpdateRequest())) as MCPConnectorMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpConnectorId(payload.connector?.server_id || serverId);
    setNotice(`Saved external MCP connector ${serverId}; availability ${payload.connector?.availability || "unknown"}.`);
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function deleteMcpConnector() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    if (!serverId) {
      throw new Error("Select an MCP connector first.");
    }
    const payload = (await api.deleteMcpConnector(serverId)) as MCPConnectorMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpConnectorId(payload.connectors[0]?.server_id || "");
    setNotice(`Deleted external MCP connector ${serverId}.`);
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function probeMcpConnector() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    if (!serverId) {
      throw new Error("Save or select an MCP connector first.");
    }
    const timeoutSeconds = Number(mcpProbeForm.timeoutSeconds || "10");
    const payload = (await api.probeMcpConnector(serverId, {
      actor_id: "operator",
      timeout_seconds: Number.isFinite(timeoutSeconds) ? Math.max(1, Math.min(60, timeoutSeconds)) : 10,
      discover_tools: mcpProbeForm.discoverTools,
      import_discovered_schemas: mcpProbeForm.importDiscoveredSchemas,
      protocol_version: mcpProbeForm.protocolVersion.trim() || "2025-11-25",
      reason: mcpProbeForm.importDiscoveredSchemas
        ? "operator probed external MCP connector and imported pending schemas"
        : "operator probed external MCP connector tools/list",
    })) as MCPConnectorProbeResponse;
    setMcpProbeResult(payload);
    if (payload.connector_config) {
      setMcpConnectorConfig(payload.connector_config);
    }
    setNotice(
      `MCP probe ${serverId}: ${payload.status}, ${payload.tool_count} discovered, ${payload.imported_tool_count} imported pending.`,
    );
    if (currentEngagementId && payload.imported_tool_count) {
      await inspectAgentToolCatalog();
    }
  }

  function useDiscoveredMcpToolSchema(tool: MCPDiscoveredToolSchema) {
    setSelectedMcpConnectorId(tool.server_id);
    setSelectedMcpToolName("");
    setMcpToolSchemaForm({
      toolName: tool.tool_name,
      title: tool.title || tool.tool_name,
      description: tool.description || "",
      inputSchemaJson: JSON.stringify(tool.input_schema || {}, null, 2),
      outputSchemaJson: JSON.stringify(tool.output_schema || {}, null, 2),
      allowedAgentRoles: mcpConnectorForm.allowedAgentRoles || selectedMcpConnector?.allowed_agent_roles.join(", ") || "supervisor",
      phases: mcpConnectorForm.phases || selectedMcpConnector?.phases.join(", ") || "report",
      riskLevel: mcpConnectorForm.riskLevel || selectedMcpConnector?.risk_level || "low",
      reviewStatus: "pending",
      exposeToLlm: false,
      requiresHumanGate: false,
      requiresPolicyDecision: false,
      notes: `Filled from read-only MCP probe; schema hash ${tool.schema_hash}. Review before exposure.`,
    });
    setMcpToolCallForm((current) => ({
      ...current,
      argumentsJson: exampleArgumentsFromJsonSchema(tool.input_schema || {}),
    }));
    setNotice(`Loaded discovered MCP schema ${tool.server_id}/${tool.tool_name} into the review form.`);
  }

  function mcpToolSchemaImportRequest(): MCPToolSchemaImportRequest {
    const allowedRoles = splitListText(mcpToolSchemaForm.allowedAgentRoles);
    const invalidRoles = allowedRoles.filter((role) => !MCP_AGENT_ROLES.includes(role));
    if (invalidRoles.length) {
      throw new Error(`Unsupported MCP tool schema Agent role(s): ${invalidRoles.join(", ")}.`);
    }
    return {
      title: mcpToolSchemaForm.title,
      description: mcpToolSchemaForm.description,
      input_schema: parseJsonObject(mcpToolSchemaForm.inputSchemaJson, "MCP input schema"),
      output_schema: parseJsonObject(mcpToolSchemaForm.outputSchemaJson, "MCP output schema"),
      allowed_agent_roles: allowedRoles,
      phases: splitListText(mcpToolSchemaForm.phases),
      risk_level: mcpToolSchemaForm.riskLevel === "high" || mcpToolSchemaForm.riskLevel === "medium" ? mcpToolSchemaForm.riskLevel : "low",
      review_status: MCP_SCHEMA_REVIEW_STATUSES.includes(mcpToolSchemaForm.reviewStatus)
        ? (mcpToolSchemaForm.reviewStatus as MCPToolSchemaImportRequest["review_status"])
        : "pending",
      expose_to_llm: mcpToolSchemaForm.exposeToLlm,
      requires_human_gate: mcpToolSchemaForm.requiresHumanGate,
      requires_policy_decision: mcpToolSchemaForm.requiresPolicyDecision,
      notes: mcpToolSchemaForm.notes,
      actor_id: "operator",
      reason: "operator imported external MCP tool schema from Web console",
    };
  }

  function mcpToolSchemaReviewRequest(): MCPToolSchemaReviewRequest {
    const importRequest = mcpToolSchemaImportRequest();
    return {
      review_status: importRequest.review_status || "pending",
      expose_to_llm: importRequest.expose_to_llm,
      risk_level: importRequest.risk_level,
      allowed_agent_roles: importRequest.allowed_agent_roles,
      phases: importRequest.phases,
      requires_human_gate: importRequest.requires_human_gate,
      requires_policy_decision: importRequest.requires_policy_decision,
      notes: importRequest.notes,
      actor_id: "operator",
      reason: "operator reviewed external MCP tool schema from Web console",
    };
  }

  async function importMcpToolSchema() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    const toolName = mcpToolSchemaForm.toolName.trim();
    if (!serverId || !toolName) {
      throw new Error("Select an MCP connector and tool name first.");
    }
    const payload = (await api.importMcpToolSchema(
      serverId,
      toolName,
      mcpToolSchemaImportRequest(),
    )) as MCPToolSchemaMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpConnectorId(serverId);
    setSelectedMcpToolName(payload.tool_schema?.tool_name || toolName);
    setNotice(`Imported MCP tool schema ${serverId}/${toolName}; review ${payload.tool_schema?.review_status || "pending"}.`);
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function reviewMcpToolSchema() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    const toolName = mcpToolSchemaForm.toolName.trim() || selectedMcpToolName;
    if (!serverId || !toolName) {
      throw new Error("Select an MCP tool schema first.");
    }
    const payload = (await api.reviewMcpToolSchema(
      serverId,
      toolName,
      mcpToolSchemaReviewRequest(),
    )) as MCPToolSchemaMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpConnectorId(serverId);
    setSelectedMcpToolName(payload.tool_schema?.tool_name || toolName);
    setNotice(`Reviewed MCP tool schema ${serverId}/${toolName}; availability ${payload.tool_schema?.availability || "unknown"}.`);
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function deleteMcpToolSchema() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    const toolName = mcpToolSchemaForm.toolName.trim() || selectedMcpToolName;
    if (!serverId || !toolName) {
      throw new Error("Select an MCP tool schema first.");
    }
    const payload = (await api.deleteMcpToolSchema(serverId, toolName)) as MCPToolSchemaMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpToolName(payload.tool_schemas.find((schema) => schema.server_id === serverId)?.tool_name || "");
    setNotice(`Deleted MCP tool schema ${serverId}/${toolName}.`);
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function callExternalMcpTool() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement before calling an external MCP tool.");
    }
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    const toolName = mcpToolSchemaForm.toolName.trim() || selectedMcpToolName;
    if (!serverId || !toolName) {
      throw new Error("Select an MCP connector and reviewed tool schema first.");
    }
    const timeoutSeconds = Number(mcpToolCallForm.timeoutSeconds || "30");
    const payload = (await api.callExternalMcpTool(currentEngagementId, serverId, toolName, {
      agent_role: MCP_AGENT_ROLES.includes(mcpToolCallForm.agentRole) ? mcpToolCallForm.agentRole : "supervisor",
      current_phase: mcpToolCallForm.currentPhase.trim() || null,
      target_asset_ids: selectedAssetIds,
      arguments: parseJsonObject(mcpToolCallForm.argumentsJson, "External MCP call arguments"),
      dry_run: mcpToolCallForm.dryRun,
      confirmed: mcpToolCallForm.confirmed,
      actor_id: "operator",
      reason: mcpToolCallForm.reason.trim() || "Operator-reviewed external MCP tool call.",
      timeout_seconds: Number.isFinite(timeoutSeconds) ? Math.max(1, Math.min(120, timeoutSeconds)) : 30,
      redact_response: true,
    })) as MCPExternalToolCallResponse;
    setMcpToolCallResult(payload);
    setNotice(`External MCP ${serverId}/${toolName}: ${payload.status} (${payload.decision}).`);
    if (currentEngagementId) {
      await refreshEngagement(currentEngagementId);
    }
  }

  async function saveRoleModelProfile() {
    const fallbackChain = parseFallbackRoutes(roleModelForm.fallbackChainJson);
    const request: ModelRoleProfileUpdateRequest = {
      inherit_default: roleModelForm.inheritDefault,
      provider: blankToNull(roleModelForm.provider),
      backend: blankToNull(roleModelForm.backend),
      model: blankToNull(roleModelForm.model),
      base_url: blankToNull(roleModelForm.baseUrl),
      api_path: blankToNull(roleModelForm.apiPath),
      auth_env: blankToNull(roleModelForm.authEnv),
      temperature: optionalFloat(roleModelForm.temperature),
      max_context_tokens: optionalInt(roleModelForm.maxContextTokens),
      max_output_tokens: optionalInt(roleModelForm.maxOutputTokens),
      per_run_token_budget: optionalInt(roleModelForm.perRunTokenBudget),
      max_tool_calls: optionalInt(roleModelForm.maxToolCalls),
      fallback_chain: fallbackChain,
      notes: roleModelForm.notes,
      api_key: roleModelForm.apiKey || null,
      clear_api_key: roleModelForm.clearApiKey,
      actor_id: "operator",
    };
    const payload = (await api.updateModelRoleProfile(selectedModelRole, request)) as ModelRoleProfileStatusResponse;
    setModelProvider(payload.model_provider);
    setRoleProfiles(payload.role_profiles || []);
    setRoleModelForm((current) => ({ ...current, apiKey: "", clearApiKey: false }));
    await refreshModelProviderCapabilities();
    setNotice(`Saved ${ROLE_LABELS[selectedModelRole]} model profile without exposing secrets.`);
  }

  async function ingestCandidateAsset() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    await api.ingestAssets(currentEngagementId, {
      discoveries: [
        {
          asset_type: assetForm.assetType,
          value: assetForm.value,
          source_id: "react-console-manual",
          source_type: "operator_manual",
          risk_flags: assetForm.riskFlag ? [assetForm.riskFlag] : [],
        },
      ],
    });
    await afterMutation(`Ingested candidate asset ${assetForm.value}.`);
  }

  async function approveSelectedAssets() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select assets first.");
    await api.approveAssets(currentEngagementId, {
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "React console approval.",
    });
    await afterMutation(`Approved ${selectedAssetIds.length} asset(s).`);
  }

  async function rejectSelectedAssets() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select assets first.");
    await api.rejectAssets(currentEngagementId, {
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "React console rejection.",
    });
    await afterMutation(`Rejected ${selectedAssetIds.length} asset(s).`);
  }

  async function runPassiveDiscovery() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.passiveDiscovery(currentEngagementId, {
      actor_id: "web_asset_agent",
      ingest_candidates: passiveForm.ingestCandidates,
      profile: {
        connector_names: csv(passiveForm.connectorNames),
        dry_run: passiveForm.dryRun,
        include_scope_seeds: passiveForm.includeScopeSeeds,
      },
    })) as { run?: { discoveries?: unknown[]; relations?: unknown[] }; ingestion?: { assets?: unknown[] } | null };
    await afterMutation(
      `Passive discovery completed: ${payload.run?.discoveries?.length || 0} candidate(s), ${
        payload.run?.relations?.length || 0
      } relation(s), ${payload.ingestion?.assets?.length || 0} ingested asset(s).`,
    );
  }

  async function runWebSurfaceProbe() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select approved assets first.");
    const payload = (await api.probeWebSurface(currentEngagementId, {
      actor_id: "web_asset_agent",
      asset_ids: selectedAssetIds,
      profile: {
        dry_run: probeForm.dryRun,
        max_assets: probeForm.maxAssets ? Number(probeForm.maxAssets) : null,
        include_tlsx: probeForm.includeTlsx,
        include_wafw00f: probeForm.includeWafw00f,
        include_cdncheck: probeForm.includeCdncheck,
        include_katana: probeForm.includeKatana,
        include_nuclei_safe: probeForm.includeNucleiSafe,
        include_naabu: probeForm.includeNaabu,
        include_nmap: probeForm.includeNmap,
      },
    })) as WebSurfaceProbeResponse;
    setLastWebProbe(payload);
    await afterMutation("Web surface probe completed.");
  }

  async function previewHandoff() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select handoff-ready assets first.");
    const payload = (await api.previewHandoff(currentEngagementId, {
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "React console handoff preview.",
      skill_refs: selectedSkillRefs,
      max_steps: null,
    })) as HandoffPreviewResponse;
    setHandoffPreview(json(payload));
    await refreshEngagement(currentEngagementId);
  }

  async function prepareHostRuns() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select handoff-ready assets first.");
    const payload = await api.prepareHostRuns(currentEngagementId, {
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "React console prepared isolated Host Pentest run.",
      skill_refs: selectedSkillRefs,
      max_steps: null,
    });
    setHandoffPreview(json(payload));
    await afterMutation("Prepared Host Agent run(s).");
  }

  async function startHostRun(runId: string) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    await api.startHostRun(currentEngagementId, runId, { actor_id: "operator" });
    await afterMutation(`Started Host run ${runId}.`);
  }

  async function materializeSelectedHostStage() {
    if (!currentEngagementId || !selectedHostRunId) {
      throw new Error("Select a Host run first.");
    }
    const payload = (await api.materializeHostStageFrameworkTasks(currentEngagementId, selectedHostRunId, {
      actor_id: "operator",
      include_completed: false,
      include_terminal_nodes: true,
      reason: "web console materialized Host LangGraph proof-loop runtime tasks",
    })) as HostStageMaterializeResponse;
    setLastHostStageMaterialize(payload);
    setHostStageState(payload.state);
    setAgentRuntime(payload.snapshot);
    await refreshEngagement(currentEngagementId, { silent: true });
    setRecoveryNotice(
      `Host stage materialized for ${selectedHostRunId}: ${payload.created_task_ids.length} created / ${payload.reused_task_ids.length} reused.`,
    );
  }

  async function runSelectedHostStageCoordinator(options: { approvedGateIds?: string[] } = {}) {
    if (!currentEngagementId || !selectedHostRunId) {
      throw new Error("Select a Host run first.");
    }
    const approvedGateIds = options.approvedGateIds || [];
    const payload = (await api.runHostStageFramework(currentEngagementId, selectedHostRunId, {
      actor_id: "operator",
      max_nodes: 6,
      start_node: "auto",
      include_completed: false,
      include_terminal_nodes: true,
      approved_gate_ids: approvedGateIds,
      reason: "web console ran Host LangGraph proof-loop coordinator",
    })) as HostStageRunResponse;
    await Promise.all([
      refreshEngagement(currentEngagementId, { silent: true }),
      loadHostRunRecovery(currentEngagementId, selectedHostRunId),
    ]);
    setLastHostStageRun(payload);
    setLastHostStageMaterialize(payload.materialization);
    setHostStageState(payload.state);
    setAgentRuntime(payload.snapshot);
    setRecoveryNotice(
      `Host stage coordinator ${payload.status}: ${payload.node_executions.length} node(s), next ${compact(
        payload.state.state.next_action,
        120,
      )}${approvedGateIds.length ? ` Approved gate(s): ${approvedGateIds.join(", ")}.` : ""}`,
    );
  }

  async function loadRuntimeTaskExecutionEnvelope(taskId: string) {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const [payload, toolLoop] = (await Promise.all([
      api.agentRuntimeTaskExecutionEnvelope(currentEngagementId, taskId, "web_console"),
      api.agentRuntimeTaskToolLoop(currentEngagementId, taskId, 50),
    ])) as [AgentRuntimeTaskExecutionEnvelopeResponse, AgentToolLoopHistoryResponse];
    setLastRuntimeTaskExecutionEnvelope(payload);
    setLastRuntimeTaskToolLoop(toolLoop);
    setRecoveryNotice(
      `Loaded Agent execution envelope for ${payload.task_id}; ${toolLoop.turns.length} tool-loop turn(s) available.`,
    );
  }

  async function loadSelectedRuntimeSessionCockpit(sessionId = selectedRuntimeSessionId, taskId = selectedRuntimeSessionTaskId) {
    if (!currentEngagementId || !sessionId) {
      throw new Error("Select a runtime session first.");
    }
    const payload = (await api.agentRuntimeSessionCockpit(currentEngagementId, sessionId, taskId)) as AgentRuntimeSessionCockpitResponse;
    setRuntimeSessionCockpit(payload);
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeSessionId(payload.session.session_id);
    setSelectedRuntimeTaskId(payload.focus_task.task.task_id);
    setRuntimeNotice(
      `Loaded session cockpit ${compact(payload.session.session_id, 24)}; focus ${compact(
        payload.focus_task.task.task_id,
        24,
      )} / ${payload.focus_task.task.status}.`,
    );
  }

  async function cancelHostRun(runId: string, terminateProcess = true) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.cancelHostRun(currentEngagementId, runId, {
      actor_id: "operator",
      reason: "operator cancelled Host run from Web console",
      terminate_process: terminateProcess,
    })) as HostRunCancelResponse;
    setHostRuns((current) => current.map((run) => (run.run_id === payload.host_run.run_id ? payload.host_run : run)));
    if (selectedHostRunId === payload.host_run.run_id) {
      setHostRunRecovery(null);
      setHostStageState(null);
      setLastHostStageRun(null);
      setRecoveryNotice(`Cancelled Host run ${payload.host_run.run_id}. Refresh recovery once evidence sync settles.`);
    }
    await afterMutation(`Cancelled Host run ${runId}.`);
  }

  function buildKnowledgeRequest(useContext: boolean) {
    const selectedAssetType = selectedAssets[0]?.asset_type || assetForm.assetType || "subdomain";
    const surface = webAssessment?.web_surface;
    const observedServices = surface?.service_observations?.map((item) => item.service).filter(Boolean) || [];
    const findingFamilies = webAssessment?.candidate_findings?.map((finding) => finding.category).filter(Boolean) || [];
    const queryTerms = [
      ...(surface?.technologies || []),
      ...(surface?.services || []),
      ...observedServices,
      ...findingFamilies,
    ].filter(Boolean);
    return {
      query: useContext ? knowledgeForm.query || queryTerms.join(" ") || "web asset intelligence" : knowledgeForm.query,
      technologies: useContext && surface?.technologies?.length ? surface.technologies : ["generic-web"],
      services: useContext && (surface?.services?.length || observedServices.length)
        ? Array.from(new Set([...(surface?.services || []), ...observedServices]))
        : ["http", "https"],
      vulnerability_families: useContext && findingFamilies.length ? Array.from(new Set(findingFamilies)) : ["exposure"],
      asset_types: [selectedAssetType],
      stages: ["web_asset", "scope_confirmation", "reporting"],
      tags: ["web"],
      source_types: ["builtin", "upstream", "tool_doc", "imported_file", "web", "experiment"],
      include_untrusted: true,
      include_expired: false,
      max_results: 8,
    };
  }

  async function searchKnowledge(useContext = false) {
    const payload = (await api.knowledgeSearch(buildKnowledgeRequest(useContext))) as KnowledgeSearchResponse;
    setKnowledgeHits(payload.hits || []);
    setKnowledgeNotice(`Knowledge search returned ${payload.hits?.length || 0} hit(s).`);
  }

  async function refreshKnowledgeCatalog() {
    const [payload, indexRuns] = await Promise.all([
      api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>,
      api.knowledgeIndexRuns() as Promise<KnowledgeIndexRunListResponse>,
    ]);
    setKnowledgeCatalog(payload.entries || []);
    setKnowledgeIndexRuns(indexRuns.index_runs || []);
    setKnowledgeNotice(
      `Knowledge catalog refreshed: ${payload.entries?.length || 0} source(s), ${indexRuns.index_runs?.length || 0} index run(s).`,
    );
  }

  async function importKnowledgeSource() {
    const payload = (await api.importKnowledgeSource({
      actor_id: "operator",
      source_id: knowledgeForm.sourceId,
      title: knowledgeForm.title,
      summary: knowledgeForm.summary,
      body: knowledgeForm.body,
      source_type: knowledgeForm.sourceType,
      status: knowledgeForm.status,
      trust_level: knowledgeForm.trustLevel,
      tags: csv(knowledgeForm.tags),
      applies_to: {
        technologies: ["generic-web"],
        services: ["http", "https"],
        vulnerability_families: ["exposure"],
        asset_types: ["subdomain", "url"],
        stages: ["web_asset", "scope_confirmation", "reporting"],
      },
      metadata: {
        imported_from: "react_console",
      },
      replace_existing: true,
    })) as KnowledgeCatalogMutationResponse;
    await refreshKnowledgeCatalog();
    setKnowledgeNotice(`Imported/updated ${payload.entry.source.source_id}.`);
  }

  async function updateKnowledgeStatus(sourceId: string, status: string) {
    await api.updateKnowledgeSourceStatus(sourceId, {
      actor_id: "operator",
      status,
      reason: "React console catalog lifecycle update.",
    });
    await refreshKnowledgeCatalog();
  }

  async function reindexKnowledge() {
    const payload = await api.reindexKnowledge({
      actor_id: "operator",
      reason: "React console reindex.",
    });
    await refreshKnowledgeCatalog();
    setKnowledgeNotice(`Knowledge reindexed. ${json(payload)}`);
  }

  async function runOnlineKnowledgeSearch() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const contextQuery = buildKnowledgeRequest(true);
    const payload = (await api.onlineKnowledgeSearch(currentEngagementId, {
      actor_id: "operator",
      provider: knowledgeOnlineForm.provider,
      query: knowledgeOnlineForm.query,
      max_results: Number(knowledgeOnlineForm.maxResults) || 5,
      base_url: knowledgeOnlineForm.baseUrl || null,
      api_key_env: knowledgeOnlineForm.apiKeyEnv || null,
      ttl_seconds: Number(knowledgeOnlineForm.ttlSeconds) || 604800,
      persist_results: knowledgeOnlineForm.persistResults,
      status: knowledgeOnlineForm.status,
      tags: csv(knowledgeOnlineForm.tags),
      applies_to: {
        technologies: contextQuery.technologies,
        services: contextQuery.services,
        vulnerability_families: contextQuery.vulnerability_families,
        asset_types: contextQuery.asset_types,
        stages: contextQuery.stages,
      },
      reason: "React console Knowledge Gateway online refresh.",
    })) as EngagementKnowledgeOnlineSearchResponse;
    setLastOnlineSearch(payload);
    await refreshKnowledgeCatalog();
    setKnowledgeNotice(
      `Online search returned ${payload.search.results.length} result(s); imported ${payload.imported_entries.length}.`,
    );
  }

  async function loadKnowledgeVersions(sourceId: string) {
    const payload = (await api.knowledgeSourceVersions(sourceId)) as KnowledgeSourceVersionListResponse;
    setKnowledgeVersionState({ sourceId, versions: payload.versions || [], diff: null });
    setKnowledgeNotice(`Loaded ${payload.versions?.length || 0} version(s) for ${sourceId}.`);
  }

  async function diffKnowledgeAgainstCurrent(sourceId: string, versionId: string) {
    const payload = (await api.diffKnowledgeSourceVersions(sourceId, {
      left_version_id: versionId,
      right_version_id: "current",
      context_lines: 3,
    })) as KnowledgeSourceDiffResponse;
    setKnowledgeVersionState((current) => ({
      sourceId,
      versions: current.sourceId === sourceId ? current.versions : [],
      diff: payload,
    }));
    setKnowledgeNotice(payload.changed ? `Diff loaded for ${sourceId}.` : `No diff between selected version and current.`);
  }

  async function rollbackKnowledgeSource(sourceId: string, versionId: string) {
    const payload = (await api.rollbackKnowledgeSource(sourceId, {
      actor_id: "operator",
      version_id: versionId,
      reason: "React console rollback after operator review.",
      status: "active",
    })) as KnowledgeCatalogMutationResponse;
    await refreshKnowledgeCatalog();
    await loadKnowledgeVersions(sourceId);
    setKnowledgeNotice(`Rolled back ${payload.entry.source.source_id} from ${versionId}.`);
  }

  function buildSkillContext() {
    const surface = webAssessment?.web_surface;
    const observedServices = surface?.service_observations?.map((item) => item.service).filter(Boolean) || [];
    const findingFamilies = webAssessment?.candidate_findings?.map((finding) => finding.category).filter(Boolean) || [];
    return {
      technologies: surface?.technologies?.length ? surface.technologies : ["generic-web"],
      services: surface?.services?.length || observedServices.length
        ? Array.from(new Set([...(surface?.services || []), ...observedServices]))
        : ["http", "https"],
      vulnerability_families: findingFamilies.length ? Array.from(new Set(findingFamilies)) : ["exposure"],
      asset_type: selectedAssets[0]?.asset_type || assetForm.assetType || "subdomain",
      risk_mode: engagementForm.riskMode,
      max_results: 8,
    };
  }

  async function recommendSkills() {
    const payload = (await api.recommendSkills({ context: buildSkillContext() })) as { recommendations: SkillRecommendation[] };
    setSkillRecommendations(payload.recommendations || []);
    setSkillNotice(`Recommended ${payload.recommendations?.length || 0} approved Skill(s).`);
  }

  async function refreshSkillDrafts() {
    const payload = (await api.skillDrafts()) as { drafts: SkillDraftSummary[] };
    setSkillDrafts(payload.drafts || []);
  }

  async function refreshSkillEvaluations(skillName = skillLifecycleForm.selectedSkill) {
    const payload = (await api.skillEvaluations(skillName || undefined)) as SkillEvaluationListResponse;
    setSkillEvaluations(payload.evaluations || []);
    setSkillNotice(`Loaded ${payload.evaluations?.length || 0} Skill evaluation record(s).`);
  }

  async function generateSkillDraft() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = await api.distillSkillDraft(currentEngagementId, {
      actor_id: "operator",
      name: skillForm.draftName || null,
      title: skillForm.draftTitle || null,
      source_run_id: currentEngagementId,
      success_level: skillForm.successLevel,
      include_host_runs: true,
    });
    setSkillNotice(json(payload));
    await refreshGlobal();
  }

  async function approveSkillDraft(skillName: string) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    await api.approveSkillDraft(currentEngagementId, skillName, {
      actor_id: "operator",
      notes: "Approved from React console alpha review.",
    });
    await refreshGlobal();
    await refreshSkillDrafts();
    setSkillNotice(`Approved Skill draft ${skillName}.`);
  }

  async function importSkillMarkdown() {
    const payload = (await api.importSkill({
      actor_id: "operator",
      markdown: skillLifecycleForm.importMarkdown,
      replace_existing: true,
      notes: "Imported from React console Skill lifecycle manager.",
    })) as SkillLifecycleMutationResponse;
    setSkillLifecycleForm((current) => ({ ...current, selectedSkill: payload.skill.name }));
    await refreshGlobal();
    setSkillNotice(`Imported Skill ${payload.skill.name} to ${payload.path}.`);
  }

  async function exportSelectedSkill(skillName = skillLifecycleForm.selectedSkill) {
    if (!skillName) throw new Error("Select or type a Skill name first.");
    const payload = (await api.exportSkill(skillName)) as SkillExportResponse;
    setLastSkillExport(payload);
    setSkillLifecycleForm((current) => ({
      ...current,
      selectedSkill: payload.skill.name,
      importMarkdown: payload.markdown,
    }));
    setSkillNotice(`Exported ${payload.skill.name}; sha256 ${payload.markdown_sha256.slice(0, 12)}...`);
  }

  async function loadSkillVersions(skillName = skillLifecycleForm.selectedSkill) {
    if (!skillName) throw new Error("Select or type a Skill name first.");
    const payload = (await api.skillVersions(skillName)) as SkillVersionListResponse;
    setSkillVersionState({ skillName: payload.skill_name, versions: payload.versions || [], diff: null });
    setSkillNotice(`Loaded ${payload.versions?.length || 0} version(s) for ${payload.skill_name}.`);
  }

  async function diffSkillAgainstCurrent(skillName: string, versionId: string) {
    const payload = (await api.diffSkillVersions(skillName, {
      left_version_id: versionId,
      right_version_id: "current",
      context_lines: 3,
    })) as SkillDiffResponse;
    setSkillVersionState((current) => ({
      skillName,
      versions: current.skillName === skillName ? current.versions : [],
      diff: payload,
    }));
    setSkillNotice(payload.changed ? `Skill diff loaded for ${skillName}.` : "No Skill diff found.");
  }

  async function rollbackSelectedSkill(skillName: string, versionId: string) {
    const payload = (await api.rollbackSkill(skillName, {
      actor_id: "operator",
      version_id: versionId,
      reason: "React console Skill rollback after operator review.",
    })) as SkillLifecycleMutationResponse;
    await refreshGlobal();
    await loadSkillVersions(skillName);
    setSkillNotice(`Rolled back Skill ${payload.skill.name} from ${versionId}.`);
  }

  async function updateSelectedSkillStatus(skillName = skillLifecycleForm.selectedSkill, status = skillLifecycleForm.status) {
    if (!skillName) throw new Error("Select or type a Skill name first.");
    const payload = (await api.updateSkillStatus(skillName, {
      actor_id: "operator",
      status,
      notes: "React console Skill lifecycle status update.",
    })) as SkillLifecycleMutationResponse;
    await refreshGlobal();
    setSkillNotice(`Updated Skill ${payload.skill.name} to ${payload.skill.status}.`);
  }

  async function evaluateSelectedSkill(skillName = skillLifecycleForm.selectedSkill) {
    const targetSkill = skillName || approvedSkills[0]?.name || skillDrafts[0]?.name;
    if (!targetSkill) throw new Error("Select or import a Skill before evaluation.");
    const payload = (await api.evaluateSkill(targetSkill, {
      actor_id: "operator",
      persist: true,
      notes: "React console offline Skill evaluation.",
      scenarios: [
        {
          scenario_id: "current-web-context",
          technologies: csv(skillLifecycleForm.evalTechnologies),
          services: csv(skillLifecycleForm.evalServices),
          vulnerability_families: csv(skillLifecycleForm.evalFamilies),
          asset_type: selectedAssets[0]?.asset_type || assetForm.assetType || "subdomain",
          risk_mode: engagementForm.riskMode,
          evidence_refs: csv(skillLifecycleForm.evalEvidenceRefs),
          expected_stage: "web_asset",
        },
      ],
    })) as SkillEvaluationResponse;
    setSkillLifecycleForm((current) => ({ ...current, selectedSkill: payload.skill.name }));
    await refreshSkillEvaluations(payload.skill.name);
    setSkillNotice(`Evaluated ${payload.skill.name}: ${payload.evaluation.status} (${payload.evaluation.score}).`);
  }

  function toggleAsset(assetId: string) {
    setSelectedAssetIds((current) =>
      current.includes(assetId) ? current.filter((item) => item !== assetId) : [...current, assetId],
    );
  }

  function toggleSkill(skillName: string) {
    setSelectedSkillRefs((current) =>
      current.includes(skillName) ? current.filter((item) => item !== skillName) : [...current, skillName],
    );
  }

  async function decideAgentAction(action: AgentActionCandidate, decision: "approve" | "reject" | "complete") {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const body = {
      actor_id: "operator",
      reason:
        decision === "approve"
          ? "Approved from Operator Console; no automatic retry is triggered by this decision."
          : decision === "reject"
            ? "Rejected from Operator Console."
            : "Marked completed from Operator Console after operator-side action.",
    };
    if (decision === "approve") {
      await api.approveAgentAction(currentEngagementId, action.action_id, body);
    } else if (decision === "reject") {
      await api.rejectAgentAction(currentEngagementId, action.action_id, body);
    } else {
      await api.completeAgentAction(currentEngagementId, action.action_id, body);
    }
    await afterMutation(`Agent action ${decision} recorded for ${compact(action.title, 72)}.`);
  }

  async function previewAgentActionRetry(action: AgentActionCandidate) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.previewAgentActionRetry(
      currentEngagementId,
      action.action_id,
    )) as AgentActionRetryPreviewResponse;
    setAgentActionRetryPreview(payload);
    setNotice(
      payload.ready
        ? `Retry preview ready for ${compact(action.title, 72)}.`
        : `Retry preview has blockers for ${compact(action.title, 72)}.`,
    );
  }

  async function runAgentActionRetry(action: AgentActionCandidate) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.retryAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: "Explicit safe retry requested from Operator Console after preview/user approval.",
    })) as AgentActionRetryResponse;
    setLastWebProbe({
      engagement_id: payload.engagement_id,
      run: payload.run,
      web_surface: payload.web_surface,
      relations: payload.relations,
      event: payload.assessment_event,
    });
    setAgentActionRetryPreview(null);
    await afterMutation(
      `Safe retry executed for ${compact(action.title, 72)} with ${payload.run.command_failures.length} failure(s).`,
    );
  }

  async function focusHostAgentAction(action: AgentActionCandidate) {
    if (!currentEngagementId || !action.source_run_id) {
      throw new Error("Host action is not bound to a Host run.");
    }
    setSelectedHostRunId(action.source_run_id);
    await loadHostRunRecovery(currentEngagementId, action.source_run_id);
    setNotice(`Focused Host run ${action.source_run_id} for ${compact(action.title, 72)}.`);
  }

  async function prepareResumeFromHostAction(action: AgentActionCandidate) {
    if (!currentEngagementId || !action.source_run_id) {
      throw new Error("Host resume action is not bound to a Host run.");
    }
    const checkpoint = hostActionCheckpoint(action);
    const checkpointArg = checkpoint && checkpoint !== "latest" ? checkpoint : null;
    const payload = (await api.prepareResumeHostRun(currentEngagementId, action.source_run_id, {
      actor_id: "operator",
      checkpoint: checkpointArg,
    })) as HostRunResumeResponse;
    setSelectedHostRunId(action.source_run_id);
    setRecoveryCheckpointInput(checkpoint || "latest");
    setHostRuns((current) => current.map((run) => (run.run_id === payload.host_run.run_id ? payload.host_run : run)));
    setHostRunRecovery(payload.recovery);
    await api.completeAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: `Prepared Host resume from ${checkpointArg || "latest"} via Agent Action queue.`,
    });
    await afterMutation(`Prepared Host resume for ${payload.host_run.run_id} from ${checkpointArg || "latest"}.`);
  }

  async function syncHostEvidenceFromAction(action: AgentActionCandidate) {
    if (!currentEngagementId || !action.source_run_id) {
      throw new Error("Host evidence action is not bound to a Host run.");
    }
    const payload = (await api.syncHostRunEvidence(currentEngagementId, action.source_run_id, {
      actor_id: "operator",
    })) as HostRunEvidenceSyncResponse;
    setSelectedHostRunId(action.source_run_id);
    setHostRunRecovery(payload.recovery);
    setSelectedHostEvidenceSyncDetail(payload);
    setSelectedHostEvidenceSyncId(payload.sync.sync_id);
    await api.completeAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: `Synced ${payload.sync.evidence_ref_count} Host evidence reference(s) via Agent Action queue.`,
    });
    await afterMutation(`Synced Host evidence for ${payload.host_run.run_id}.`);
  }

  async function retryRuntimeTaskFromAction(action: AgentActionCandidate) {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const taskId = runtimeActionTaskId(action);
    if (!taskId) {
      throw new Error("Runtime action is not bound to a runtime task.");
    }
    const payload = (await api.retryAgentRuntimeTask(currentEngagementId, taskId, {
      branch_mode: "retry",
      status: "ready",
      title: `Retry after ${action.action_type}`,
      objective: action.agent_instruction,
      next_action: action.operator_action,
      reason: `Retry requested from Agent Action ${action.action_id}.`,
      actor_id: "operator",
      metadata: {
        created_from_agent_action: true,
        source_action_id: action.action_id,
        source_task_id: taskId,
      },
    })) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    focusRuntimeTask(payload.task);
    await api.completeAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: `Created runtime retry task ${payload.task.task_id} from Agent Action queue.`,
    });
    await afterMutation(`Created runtime retry task ${payload.task.task_id}.`);
  }

  async function runAction(action: () => Promise<void>, failurePrefix = "Action failed") {
    setBusy(true);
    try {
      await action();
    } catch (error) {
      setNotice(`${failurePrefix}: ${(error as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <div>
          <p className="eyebrow">NetSec Agent V2</p>
          <h1>{t("app.title")}</h1>
          <p className="header-copy">
            {t("app.subtitle")}
          </p>
          <p className="muted">{t("agent.languageHint")}</p>
        </div>
        <div className="status-grid">
          <LanguageSelector />
          <Badge tone={health?.status === "ok" ? "ok" : "warn"}>{health ? `${health.host}:${health.port}` : "API ..."}</Badge>
          <Badge tone={hostModelReady ? "ok" : "warn"}>
            {hostModelProfile
              ? `host: ${hostModelProfile.provider}/${hostModelProfile.model}`
              : modelProvider
                ? `${modelProvider.provider}/${modelProvider.model}`
                : "model ..."}
          </Badge>
          <Badge tone={flowState?.ready_for_handoff ? "ok" : "neutral"}>{flowState?.current_phase || t("header.noEngagement")}</Badge>
          <Badge tone={readinessTone(readiness?.overall_status)}>{readiness?.overall_status || "readiness ..."}</Badge>
          <Badge tone={busy ? "warn" : "ok"}>{busy ? t("header.working") : t("header.ready")}</Badge>
        </div>
      </header>

      <main className="dashboard-grid">
        <Panel title={t("cockpit.title")} eyebrow={t("cockpit.eyebrow")} span="span-12">
          <div className="cockpit-layout">
            <div className="cockpit-main">
              <label>
                {t("cockpit.promptLabel")}
                <textarea
                  className="cockpit-prompt"
                  value={intakeForm.message}
                  onChange={(event) => setIntakeForm({ ...intakeForm, message: event.target.value })}
                  placeholder={t("cockpit.placeholder")}
                />
              </label>
              <div className="button-row">
                <button className="primary" onClick={() => runAction(planOperatorIntake, t("error.planIntake"))}>
                  {t("cockpit.plan")}
                </button>
                <button
                  onClick={() => runAction(commitOperatorIntake, t("error.commitIntake"))}
                  disabled={Boolean(operatorIntakePlan?.blockers?.length)}
                >
                  {t("cockpit.commit")}
                </button>
                <button
                  onClick={() =>
                    setIntakeForm({
                      ...intakeForm,
                      message: defaultUrlExampleMessage(locale),
                    })
                  }
                >
                  {t("cockpit.useUrlExample")}
                </button>
              </div>
              <p className="muted">{operatorIntakeNotice}</p>
              {operatorIntakePlan ? (
                <div className="intake-summary">
                  <div className="summary-strip">
                    <span>{operatorIntakePlan.start_phase}</span>
                    <span>{operatorIntakePlan.inferred_intent}</span>
                    <span>{String((operatorIntakePlan.engagement_request as Record<string, unknown>).risk_mode || "-")}</span>
                    <span>{operatorIntakePlan.runtime_config.selected_entry_role}</span>
                    <span>{operatorIntakePlan.runtime_config.knowledge_default} {t("cockpit.knowledge")}</span>
                    <span>{operatorIntakePlan.runtime_config.online_search_default} {t("cockpit.search")}</span>
                    <span>{operatorIntakePlan.runtime_config.skill_loading_default} {t("cockpit.skills")}</span>
                    <span>{operatorIntakePlan.runtime_config.use_context_cache ? t("cockpit.cacheOn") : t("cockpit.cacheOff")}</span>
                    <span>{t("agent.responseLanguage")}: {operatorIntakePlan.runtime_config.response_language || responseLanguage}</span>
                    <span>{operatorIntakePlan.intake_route.decision_envelope.decision_owner}</span>
                  </div>
                  <div className="intake-grid">
                    <div>
                      <h3>{t("cockpit.targets")}</h3>
                      <div className="compact-list">
                        {operatorIntakePlan.targets.slice(0, 6).map((target) => (
                          <p key={`${target.target_type}-${target.value}-${target.port || ""}`}>
                            <strong>{target.target_type}</strong> {target.value}
                            <span>
                              {target.port ? `port ${target.port} / ` : ""}
                              confidence {target.confidence.toFixed(2)} / {target.reason}
                            </span>
                          </p>
                        ))}
                        {!operatorIntakePlan.targets.length && <Empty>{t("cockpit.noTargets")}</Empty>}
                      </div>
                    </div>
                    <div>
                      <h3>{t("cockpit.decisions")}</h3>
                      <div className="card-list">
                        {operatorIntakePlan.confirmation_cards.slice(0, 5).map((card) => (
                          <div className="decision-card" key={card.card_id}>
                            <div>
                              <strong>{card.title}</strong>
                              {card.required && <Badge tone="warn">{t("cockpit.required")}</Badge>}
                            </div>
                            <p>{card.summary}</p>
                            <small>{card.options.join(" / ")}</small>
                          </div>
                        ))}
                      </div>
                    </div>
                    <div>
                      <h3>LLM-first decision trace</h3>
                      <div className="compact-list">
                        <p>
                          <strong>{operatorIntakePlan.intake_route.decision_envelope.decision_backend}</strong>
                          <span>
                            owner {operatorIntakePlan.intake_route.decision_envelope.decision_owner} / confidence{" "}
                            {operatorIntakePlan.intake_route.routing_confidence.toFixed(2)}
                          </span>
                        </p>
                        <p>
                          <strong>Decision space</strong>
                          <span>{operatorIntakePlan.intake_route.decision_envelope.allowed_decision_space.join(" / ")}</span>
                        </p>
                        <p>
                          <strong>Trace</strong>
                          <span>{operatorIntakePlan.intake_route.decision_envelope.reasoning_trace.slice(0, 6).join(" / ")}</span>
                        </p>
                        <p>
                          <strong>Repair hint</strong>
                          <span>{operatorIntakePlan.intake_route.decision_envelope.repair_hint}</span>
                        </p>
                      </div>
                    </div>
                    <div>
                      <h3>Next actions</h3>
                      <div className="compact-list">
                        {operatorIntakePlan.next_actions.map((action) => (
                          <p key={action}>
                            <strong>{action}</strong>
                            <span>
                              This is a planned control-plane action, not automatic target-facing execution.
                            </span>
                          </p>
                        ))}
                      </div>
                    </div>
                  </div>
                  {(operatorIntakePlan.warnings.length > 0 || operatorIntakePlan.blockers.length > 0) && (
                    <div className={operatorIntakePlan.blockers.length ? "warning-box" : "callout"}>
                      {operatorIntakePlan.blockers.length > 0 && (
                        <p>
                          <strong>{t("cockpit.blockers")}</strong> {operatorIntakePlan.blockers.join(" / ")}
                        </p>
                      )}
                      {operatorIntakePlan.warnings.length > 0 && (
                        <p>
                          <strong>{t("cockpit.warnings")}</strong> {operatorIntakePlan.warnings.join(" / ")}
                        </p>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <div className="callout">
                  The Cockpit is the preferred V2 entry point: it maps natural language to ScopePolicySnapshot,
                  Web Asset Agent or Host Agent start phase, Knowledge/Skill/search defaults, and confirmation cards.
                </div>
              )}
            </div>
            <aside className="cockpit-side">
              <div className="form-grid one-col">
                <label>
                  Optional engagement ID
                  <input
                    value={intakeForm.engagementId}
                    onChange={(event) => setIntakeForm({ ...intakeForm, engagementId: event.target.value })}
                    placeholder="blank = deterministic generated ID"
                  />
                </label>
                <label>
                  Start phase
                  <select
                    value={intakeForm.preferredStartPhase}
                    onChange={(event) => setIntakeForm({ ...intakeForm, preferredStartPhase: event.target.value })}
                  >
                    <option value="auto">Auto</option>
                    <option value="asset_discovery">Asset discovery</option>
                    <option value="scope_confirmation">Scope confirmation</option>
                    <option value="web_surface_assessment">Web surface assessment</option>
                    <option value="host_pentest_direct_review">Host pentest direct review</option>
                  </select>
                </label>
                <label>
                  Risk mode
                  <select
                    value={intakeForm.riskMode}
                    onChange={(event) => setIntakeForm({ ...intakeForm, riskMode: event.target.value })}
                  >
                    <option value="auto">Auto</option>
                    {RISK_MODES.map((mode) => (
                      <option key={mode} value={mode}>
                        {mode}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Autonomy
                  <select
                    value={intakeForm.autonomyMode}
                    onChange={(event) => setIntakeForm({ ...intakeForm, autonomyMode: event.target.value })}
                  >
                    {AUTONOMY_MODES.map((mode) => (
                      <option key={mode} value={mode}>
                        {mode}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Online search
                  <select
                    value={intakeForm.onlineSearch}
                    onChange={(event) => setIntakeForm({ ...intakeForm, onlineSearch: event.target.value })}
                  >
                    <option value="auto">Auto</option>
                    <option value="enabled">Enabled</option>
                    <option value="disabled">Disabled</option>
                  </select>
                </label>
                <label>
                  Skill loading
                  <select
                    value={intakeForm.skillMode}
                    onChange={(event) => setIntakeForm({ ...intakeForm, skillMode: event.target.value })}
                  >
                    <option value="auto">Auto recommend</option>
                    <option value="manual">Manual select</option>
                    <option value="disabled">Disabled</option>
                  </select>
                </label>
              </div>
              <div className="checkbox-row">
                <label>
                  <input
                    type="checkbox"
                    checked={intakeForm.knowledgeEnabled}
                    onChange={(event) => setIntakeForm({ ...intakeForm, knowledgeEnabled: event.target.checked })}
                  />
                  Knowledge on
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={intakeForm.useContextCache}
                    onChange={(event) => setIntakeForm({ ...intakeForm, useContextCache: event.target.checked })}
                  />
                  Context cache
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={intakeForm.seedCandidateAssets}
                    onChange={(event) => setIntakeForm({ ...intakeForm, seedCandidateAssets: event.target.checked })}
                  />
                  Seed candidates
                </label>
              </div>
              {operatorIntakePlan && (
                <pre className="json-view intake-json">
                  {json({
                    plan_id: operatorIntakePlan.plan_id,
                    engagement_request: operatorIntakePlan.engagement_request,
                    passive_profile: operatorIntakePlan.passive_profile,
                    web_probe_profile: operatorIntakePlan.web_probe_profile,
                    agent_context_defaults: operatorIntakePlan.agent_context_defaults,
                    token_policy: operatorIntakePlan.runtime_config.token_policy,
                  })}
                </pre>
              )}
              {operatorIntakeHistory ? (
                <div className="callout">
                  <div className="worker-report-head">
                    <strong>Memory & cache</strong>
                    <Badge tone={operatorIntakeHistory.context_cache.enabled ? "ok" : "neutral"}>
                      {operatorIntakeHistory.context_cache.enabled ? "cache on" : "cache off"}
                    </Badge>
                  </div>
                  <p className="muted">
                    {compact(operatorIntakeHistory.context_cache.cache_key, 54)} · start hint{" "}
                    {operatorIntakeHistory.context_cache.start_phase_hint || "-"}
                  </p>
                  <ul className="compact-list">
                    {operatorIntakeHistory.conversation_tail.slice(-4).map((turn) => (
                      <li key={turn.turn_id}>
                        <strong>{turn.role}</strong> {compact(turn.summary, 130)}
                      </li>
                    ))}
                  </ul>
                  {operatorIntakeHistory.context_cache.invalidation_signals.length ? (
                    <p className="muted">
                      Invalidations:{" "}
                      {operatorIntakeHistory.context_cache.invalidation_signals
                        .slice(0, 2)
                        .map((item) => compact(item, 90))
                        .join(" / ")}
                    </p>
                  ) : null}
                </div>
              ) : null}
            </aside>
          </div>
        </Panel>

        <Panel title="Engagement & model" eyebrow="Scope + provider" span="span-4">
          <div className="form-grid one-col">
            <label>
              Existing engagements
              <select
                value={currentEngagementId}
                onChange={(event) => void runAction(() => selectExistingEngagement(event.target.value), "Load engagement failed")}
              >
                <option value="">Create or select...</option>
                {engagements.map((engagement) => (
                  <option key={engagement.engagement_id} value={engagement.engagement_id}>
                    {engagement.engagement_id} / {engagement.current_phase}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Engagement ID
              <input
                value={engagementForm.engagementId}
                onChange={(event) => setEngagementForm({ ...engagementForm, engagementId: event.target.value })}
              />
            </label>
            <label>
              Root domains
              <input
                value={engagementForm.rootDomains}
                onChange={(event) => setEngagementForm({ ...engagementForm, rootDomains: event.target.value })}
              />
            </label>
            <label>
              CIDRs
              <input
                placeholder="192.0.2.0/24"
                value={engagementForm.cidrs}
                onChange={(event) => setEngagementForm({ ...engagementForm, cidrs: event.target.value })}
              />
            </label>
            <label>
              ASNs
              <input
                placeholder="AS64512"
                value={engagementForm.asns}
                onChange={(event) => setEngagementForm({ ...engagementForm, asns: event.target.value })}
              />
            </label>
            <label>
              Risk mode
              <select
                value={engagementForm.riskMode}
                onChange={(event) => setEngagementForm({ ...engagementForm, riskMode: event.target.value })}
              >
                {RISK_MODES.map((mode) => (
                  <option key={mode} value={mode}>
                    {mode}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="button-row">
            <button className="primary" onClick={() => runAction(createEngagement, t("error.createEngagement"))}>
              Create engagement
            </button>
            <button onClick={() => currentEngagementId && runAction(() => refreshEngagement(currentEngagementId))}>
              Refresh
            </button>
          </div>
          <div className="callout">
            <strong>Current:</strong> {currentEngagementId || "none"}
            <br />
            {activeEngagement && (
              <>
                <span>
                  Scope roots: {activeEngagement.scope_snapshot.allowed_roots.join(", ")} · phase{" "}
                  {activeEngagement.current_phase}
                </span>
                <br />
              </>
            )}
            <span>{notice}</span>
          </div>

          <h3>Active runtime quotas</h3>
          <div className="summary-strip">
            {QUOTA_KEYS.map((key) => (
              <span key={key}>
                {QUOTA_LABELS[key]} <strong>{displayedQuotas[key]}</strong>
              </span>
            ))}
          </div>
          <p className="muted">
            Scope snapshot stays immutable; quota adjustments are audited runtime overlays.{" "}
            {quotaState
              ? `${quotaState.adjustment_count} adjustment(s), latest ${quotaState.latest_event?.created_at || "baseline"}.`
              : "Load an engagement to inspect active quotas."}
          </p>
          <div className="form-grid two-col">
            {QUOTA_KEYS.map((key) => (
              <label key={key}>
                {QUOTA_LABELS[key]}
                <input
                  value={quotaForm.quotas[key]}
                  onChange={(event) =>
                    setQuotaForm((current) => ({
                      ...current,
                      quotas: { ...current.quotas, [key]: event.target.value },
                    }))
                  }
                />
                <small>baseline {baselineQuotas[key]}</small>
              </label>
            ))}
          </div>
          <label>
            Quota decision reason
            <input
              value={quotaForm.reason}
              onChange={(event) => setQuotaForm((current) => ({ ...current, reason: event.target.value }))}
            />
          </label>
          <div className="button-row">
            <button onClick={() => runAction(adjustEngagementQuotas, "Adjust quotas failed")}>Save active quotas</button>
          </div>

          <h3>Model provider</h3>
          <div className="form-grid one-col">
            <label>
              Provider
              <input
                list="model-provider-presets"
                value={modelForm.provider}
                onChange={(event) => setModelForm({ ...modelForm, provider: event.target.value })}
              />
            </label>
            <datalist id="model-provider-presets">
              {(modelProviderCapabilities?.presets || []).map((preset) => (
                <option key={preset.provider} value={preset.provider}>
                  {preset.label}
                </option>
              ))}
            </datalist>
            <label>
              Backend
              <select value={modelForm.backend} onChange={(event) => setModelForm({ ...modelForm, backend: event.target.value })}>
                {(modelProviderCapabilities?.supported_backends || ["auto", "litellm", "legacy_openai_compatible", "ollama_legacy"]).map((backend) => (
                  <option key={backend} value={backend}>
                    {backend}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Model
              <input value={modelForm.model} onChange={(event) => setModelForm({ ...modelForm, model: event.target.value })} />
            </label>
            <label>
              Base URL
              <input value={modelForm.baseUrl} onChange={(event) => setModelForm({ ...modelForm, baseUrl: event.target.value })} />
            </label>
            <label>
              API path
              <input value={modelForm.apiPath} onChange={(event) => setModelForm({ ...modelForm, apiPath: event.target.value })} />
            </label>
            <label>
              Auth env
              <input value={modelForm.authEnv} onChange={(event) => setModelForm({ ...modelForm, authEnv: event.target.value })} />
            </label>
            <label>
              API key
              <input
                type="password"
                placeholder="stored in ignored runtime secret file"
                value={modelForm.apiKey}
                onChange={(event) => setModelForm({ ...modelForm, apiKey: event.target.value })}
              />
            </label>
          </div>
          <div className="button-row">
            <button onClick={() => runAction(saveModelProvider, "Save model provider failed")}>Save model config</button>
            <button onClick={() => runAction(() => checkModelProvider(false), "Check model capability failed")}>
              Check capability
            </button>
            <button onClick={() => runAction(() => checkModelProvider(true), "Live model probe failed")}>
              Live probe
            </button>
          </div>
          {modelProviderCapabilities && (
            <div className="callout">
              <strong>Provider substrate</strong> · LiteLLM{" "}
              {modelProviderCapabilities.litellm_available ? "available" : "not installed"} · active backend{" "}
              {modelProviderCapabilities.active_provider.resolved_backend} · litellm model{" "}
              {modelProviderCapabilities.active_provider.litellm_model || "-"}
              <br />
              Capabilities: tools {String(modelProviderCapabilities.active_provider.supports_tool_calling)} · JSON{" "}
              {String(modelProviderCapabilities.active_provider.supports_json_mode)} · streaming{" "}
              {String(modelProviderCapabilities.active_provider.supports_streaming)} · family{" "}
              {modelProviderCapabilities.active_provider.provider_family}
              {modelProviderCapabilities.active_provider.warnings.length ? (
                <ul>
                  {modelProviderCapabilities.active_provider.warnings.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          )}
          {modelProviderCheck && (
            <div className="callout">
              <strong>Last provider check</strong> · {modelProviderCheck.capability.provider}/
              {modelProviderCheck.capability.model} · backend {modelProviderCheck.capability.resolved_backend} · probe{" "}
              {modelProviderCheck.probe_status}
              {modelProviderCheck.probe_error ? (
                <p className="muted">
                  {modelProviderCheck.probe_error_type || "error"}: {modelProviderCheck.probe_error}
                </p>
              ) : null}
            </div>
          )}

          <h3>Role model profiles</h3>
          <div className="summary-strip">
            {roleProfiles.length ? (
              roleProfiles.map((profile) => (
                <button
                  className="mini"
                  key={profile.role}
                  onClick={() => setSelectedModelRole(profile.role)}
                  title={profile.notes || profile.role}
                >
                  {ROLE_LABELS[profile.role]}{" "}
                  <Badge tone={roleProfileTone(profile)}>
                    {profile.selected_route}:{profile.resolved_backend}/{profile.provider}/{profile.model}
                  </Badge>
                </button>
              ))
            ) : (
              <span className="muted">Role profiles will appear after the API loads.</span>
            )}
          </div>
          {selectedRoleProfile && (
            <div className="callout">
              <strong>{ROLE_LABELS[selectedRoleProfile.role]}</strong> · route {selectedRoleProfile.selected_route} ·{" "}
              backend {selectedRoleProfile.resolved_backend} · {selectedRoleProfile.configured ? "configured" : "needs key/provider"}
              <br />
              Budget: {selectedRoleProfile.per_run_token_budget || "-"} tokens · tool calls{" "}
              {selectedRoleProfile.max_tool_calls ?? "-"} · fallback {selectedRoleProfile.fallback_configured_count}/
              {selectedRoleProfile.fallback_count}
            </div>
          )}
          <div className="form-grid two-col">
            <label>
              Role
              <select
                value={selectedModelRole}
                onChange={(event) => setSelectedModelRole(event.target.value as ModelAgentRole)}
              >
                {MODEL_AGENT_ROLES.map((role) => (
                  <option key={role} value={role}>
                    {ROLE_LABELS[role]}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Inherit global route
              <select
                value={roleModelForm.inheritDefault ? "true" : "false"}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, inheritDefault: event.target.value === "true" })}
              >
                <option value="true">Inherit default, allow role overrides</option>
                <option value="false">Use independent role route</option>
              </select>
            </label>
            <label>
              Role provider
              <input
                list="model-provider-presets"
                placeholder={roleModelForm.inheritDefault ? "blank = inherit global provider" : "required"}
                value={roleModelForm.provider}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, provider: event.target.value })}
              />
            </label>
            <label>
              Role backend
              <select
                value={roleModelForm.backend}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, backend: event.target.value })}
              >
                <option value="">blank = inherit/default auto</option>
                {(modelProviderCapabilities?.supported_backends || ["auto", "litellm", "legacy_openai_compatible", "ollama_legacy"]).map((backend) => (
                  <option key={backend} value={backend}>
                    {backend}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Role model
              <input
                placeholder={roleModelForm.inheritDefault ? "blank = inherit global model" : "required"}
                value={roleModelForm.model}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, model: event.target.value })}
              />
            </label>
            <label>
              Role base URL
              <input value={roleModelForm.baseUrl} onChange={(event) => setRoleModelForm({ ...roleModelForm, baseUrl: event.target.value })} />
            </label>
            <label>
              Role API path
              <input value={roleModelForm.apiPath} onChange={(event) => setRoleModelForm({ ...roleModelForm, apiPath: event.target.value })} />
            </label>
            <label>
              Role auth env
              <input
                placeholder={roleModelForm.inheritDefault ? "blank = inherit global env" : "e.g. HOST_MODEL_KEY"}
                value={roleModelForm.authEnv}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, authEnv: event.target.value })}
              />
            </label>
            <label>
              Role API key
              <input
                type="password"
                placeholder="write-only; never returned by API"
                value={roleModelForm.apiKey}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, apiKey: event.target.value })}
              />
            </label>
            <label>
              Temperature
              <input
                type="number"
                min="0"
                max="2"
                step="0.05"
                value={roleModelForm.temperature}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, temperature: event.target.value })}
              />
            </label>
            <label>
              Max context tokens
              <input
                type="number"
                min="1024"
                value={roleModelForm.maxContextTokens}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, maxContextTokens: event.target.value })}
              />
            </label>
            <label>
              Max output tokens
              <input
                type="number"
                min="128"
                value={roleModelForm.maxOutputTokens}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, maxOutputTokens: event.target.value })}
              />
            </label>
            <label>
              Per-run token budget
              <input
                type="number"
                min="1024"
                value={roleModelForm.perRunTokenBudget}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, perRunTokenBudget: event.target.value })}
              />
            </label>
            <label>
              Max tool calls
              <input
                type="number"
                min="0"
                value={roleModelForm.maxToolCalls}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, maxToolCalls: event.target.value })}
              />
            </label>
            <label>
              Clear role key on save
              <select
                value={roleModelForm.clearApiKey ? "true" : "false"}
                onChange={(event) => setRoleModelForm({ ...roleModelForm, clearApiKey: event.target.value === "true" })}
              >
                <option value="false">Keep current secret</option>
                <option value="true">Clear secret for role auth env</option>
              </select>
            </label>
          </div>
          <label>
            Fallback chain JSON
            <textarea
              spellCheck={false}
              value={roleModelForm.fallbackChainJson}
              onChange={(event) => setRoleModelForm({ ...roleModelForm, fallbackChainJson: event.target.value })}
            />
          </label>
          <label>
            Role notes
            <textarea
              value={roleModelForm.notes}
              onChange={(event) => setRoleModelForm({ ...roleModelForm, notes: event.target.value })}
            />
          </label>
          <button onClick={() => runAction(saveRoleModelProfile, "Save role model profile failed")}>
            Save role model profile
          </button>

          <h3>External MCP connectors</h3>
          <p className="muted">
            MCP is only for operator-provided external services. Kali shell, files, scanners, web search, Knowledge and Skills
            remain native Tool Runtime capabilities.
          </p>
          <div className="summary-strip">
            <Badge tone={mcpConnectorConfig?.source === "runtime_config" ? "ok" : "neutral"}>
              {mcpConnectorConfig?.source || "loading"}
            </Badge>
            <span>{String(mcpConnectorConfig?.metrics.connector_count || 0)} connector(s)</span>
            <span>{String(mcpConnectorConfig?.metrics.enabled_count || 0)} enabled</span>
            <span>{String(mcpConnectorConfig?.metrics.configured_count || 0)} configured</span>
            <span>{String(mcpConnectorConfig?.metrics.invalid_count || 0)} invalid</span>
          </div>
          <p className="muted">
            Catalog path {compact(mcpConnectorConfig?.catalog_path, 58)} · runtime config{" "}
            {compact(mcpConnectorConfig?.config_path, 58)}
          </p>
          <div className="form-grid two-col">
            <label>
              Existing connector
              <select value={selectedMcpConnectorId} onChange={(event) => setSelectedMcpConnectorId(event.target.value)}>
                <option value="">New connector...</option>
                {mcpConnectorConfig?.connectors.map((connector) => (
                  <option key={connector.server_id} value={connector.server_id}>
                    {connector.server_id} / {connector.availability}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Connector ID
              <input
                value={mcpConnectorForm.serverId}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, serverId: event.target.value })}
              />
            </label>
            <label>
              Transport
              <select
                value={mcpConnectorForm.transport}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, transport: event.target.value })}
              >
                <option value="stdio">stdio</option>
                <option value="http">http</option>
              </select>
            </label>
            <label>
              Risk
              <select
                value={mcpConnectorForm.riskLevel}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, riskLevel: event.target.value })}
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
              </select>
            </label>
            <label>
              Allowed roles
              <input
                placeholder="supervisor, web_asset_intelligence, host_pentest"
                value={mcpConnectorForm.allowedAgentRoles}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, allowedAgentRoles: event.target.value })}
              />
            </label>
            <label>
              Phases
              <input
                placeholder="report, asset_discovery"
                value={mcpConnectorForm.phases}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, phases: event.target.value })}
              />
            </label>
          </div>
          {mcpConnectorForm.transport === "stdio" ? (
            <label>
              stdio command JSON
              <textarea
                spellCheck={false}
                value={mcpConnectorForm.commandJson}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, commandJson: event.target.value })}
              />
            </label>
          ) : (
            <label>
              MCP HTTP URL
              <input
                value={mcpConnectorForm.url}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, url: event.target.value })}
              />
            </label>
          )}
          <div className="form-grid two-col">
            <label>
              Schema review
              <select
                value={mcpConnectorForm.schemaReviewStatus}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, schemaReviewStatus: event.target.value })}
              >
                {MCP_SCHEMA_REVIEW_STATUSES.map((status) => (
                  <option key={status} value={status}>
                    {status}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Approved tool names
              <input
                placeholder="blank until schema review"
                value={mcpConnectorForm.approvedToolNames}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, approvedToolNames: event.target.value })}
              />
            </label>
          </div>
          <div className="checkbox-row">
            <label>
              <input
                type="checkbox"
                checked={mcpConnectorForm.enabled}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, enabled: event.target.checked })}
              />
              Enabled
            </label>
            <label>
              <input
                type="checkbox"
                checked={mcpConnectorForm.requireSchemaReview}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, requireSchemaReview: event.target.checked })}
              />
              Require schema review
            </label>
            <label>
              <input
                type="checkbox"
                checked={mcpConnectorForm.exposeToLlm}
                onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, exposeToLlm: event.target.checked })}
              />
              Expose reviewed tools to LLM
            </label>
          </div>
          <label>
            Prompt hint
            <input
              value={mcpConnectorForm.promptHint}
              onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, promptHint: event.target.value })}
            />
          </label>
          <label>
            Connector notes
            <textarea
              value={mcpConnectorForm.notes}
              onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, notes: event.target.value })}
            />
          </label>
          <div className="button-row">
            <button onClick={() => runAction(saveMcpConnector, "Save MCP connector failed")}>Save MCP connector</button>
            <button onClick={() => runAction(probeMcpConnector, "Probe MCP connector failed")}>Probe tools/list</button>
            <button onClick={() => runAction(deleteMcpConnector, "Delete MCP connector failed")}>Delete selected connector</button>
            <button onClick={() => runAction(refreshGlobal, "Refresh MCP connectors failed")}>Refresh connectors</button>
          </div>
          <details open>
            <summary>Read-only MCP probe</summary>
            <p className="muted">
              Probe sends only initialize and optional tools/list. It never calls external MCP tools, and discovered schemas
              stay hidden from LLM prompts until connector and schema review are both approved.
            </p>
            <div className="form-grid two-col">
              <label>
                Timeout seconds
                <input
                  type="number"
                  min="1"
                  max="60"
                  value={mcpProbeForm.timeoutSeconds}
                  onChange={(event) => setMcpProbeForm({ ...mcpProbeForm, timeoutSeconds: event.target.value })}
                />
              </label>
              <label>
                Protocol version
                <input
                  value={mcpProbeForm.protocolVersion}
                  onChange={(event) => setMcpProbeForm({ ...mcpProbeForm, protocolVersion: event.target.value })}
                />
              </label>
            </div>
            <div className="checkbox-row">
              <label>
                <input
                  type="checkbox"
                  checked={mcpProbeForm.discoverTools}
                  onChange={(event) => setMcpProbeForm({ ...mcpProbeForm, discoverTools: event.target.checked })}
                />
                Discover tools/list
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={mcpProbeForm.importDiscoveredSchemas}
                  onChange={(event) => setMcpProbeForm({ ...mcpProbeForm, importDiscoveredSchemas: event.target.checked })}
                />
                Import new/changed schemas as pending
              </label>
            </div>
            {mcpProbeResult ? (
              <div className="compact-list">
                <div className="summary-strip">
                  <Badge tone={mcpProbeTone(mcpProbeResult.status)}>{mcpProbeResult.status}</Badge>
                  <span>{mcpProbeResult.initialized ? "initialized" : "not initialized"}</span>
                  <span>{mcpProbeResult.tool_count} discovered</span>
                  <span>{mcpProbeResult.imported_tool_count} imported pending</span>
                  <span>{mcpProbeResult.duration_ms} ms</span>
                </div>
                {mcpProbeResult.error ? <p className="warning-box">{mcpProbeResult.error}</p> : null}
                <p className="muted">
                  server {compact(String(mcpProbeResult.server_info["name"] || mcpProbeResult.server_info["title"] || "-"), 40)} · protocol{" "}
                  {mcpProbeResult.protocol_version_sent}
                  {mcpProbeResult.protocol_version_accepted ? ` / accepted ${mcpProbeResult.protocol_version_accepted}` : ""}
                </p>
                <ul className="compact-list">
                  {mcpProbeResult.checks.slice(0, 5).map((check) => (
                    <li key={check.check_id}>
                      <strong>{check.check_id}</strong>{" "}
                      <Badge tone={check.status === "ok" ? "ok" : check.status === "blocked" ? "danger" : "warn"}>{check.status}</Badge>
                      <br />
                      <span className="muted">{compact(check.summary, 150)}</span>
                      {check.status !== "ok" && check.remediation ? (
                        <>
                          <br />
                          <span className="muted">Fix: {compact(check.remediation, 150)}</span>
                        </>
                      ) : null}
                    </li>
                  ))}
                </ul>
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Discovered tool</th>
                        <th>Status</th>
                        <th>Schema / action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {mcpProbeResult.discovered_tools.length ? (
                        mcpProbeResult.discovered_tools.map((tool) => (
                          <tr key={`${tool.server_id}:${tool.tool_name}:${tool.schema_hash}`}>
                            <td>
                              <strong>{tool.tool_name}</strong>
                              <div className="muted">{compact(tool.description || tool.title, 120)}</div>
                            </td>
                            <td>
                              <Badge tone={mcpProbeTone(tool.import_status)}>{tool.import_status}</Badge>
                              {tool.checks.some((check) => check.status === "blocked") ? <Badge tone="danger">schema issue</Badge> : null}
                            </td>
                            <td>
                              <div className="muted">hash {compact(tool.schema_hash, 18)}</div>
                              <button
                                disabled={tool.import_status === "invalid"}
                                onClick={() => useDiscoveredMcpToolSchema(tool)}
                              >
                                Fill review form
                              </button>
                            </td>
                          </tr>
                        ))
                      ) : (
                        <tr>
                          <td colSpan={3}>No tools discovered yet.</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : (
              <Empty>No MCP probe result yet.</Empty>
            )}
          </details>
          {selectedMcpConnector ? (
            <div className="callout">
              <div className="worker-report-head">
                <strong>{selectedMcpConnector.server_id}</strong>
                <Badge tone={mcpConnectorTone(selectedMcpConnector)}>{selectedMcpConnector.availability}</Badge>
              </div>
              <ul className="compact-list">
                {selectedMcpConnector.checks.slice(0, 4).map((check) => (
                  <li key={check.check_id}>
                    <strong>{check.check_id}</strong> <Badge tone={check.status === "ok" ? "ok" : check.status === "blocked" ? "danger" : "warn"}>{check.status}</Badge>
                    <br />
                    <span className="muted">{compact(check.summary, 150)}</span>
                    {check.status !== "ok" && check.remediation ? (
                      <>
                        <br />
                        <span className="muted">Fix: {compact(check.remediation, 150)}</span>
                      </>
                    ) : null}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          <details>
            <summary>External MCP tool schema review</summary>
            <p className="muted">
              Import concrete MCP tool schemas here. A schema is inert until the parent connector and the tool schema are both
              approved and exposed.
            </p>
            <div className="summary-strip">
              <span>{String(mcpConnectorConfig?.metrics.tool_schema_count || 0)} schema(s)</span>
              <span>{String(mcpConnectorConfig?.metrics.tool_schema_pending_count || 0)} pending</span>
              <span>{String(mcpConnectorConfig?.metrics.tool_schema_approved_count || 0)} approved</span>
              <span>{String(mcpConnectorConfig?.metrics.tool_schema_exposed_count || 0)} exposed</span>
            </div>
            <div className="form-grid two-col">
              <label>
                Existing schema
                <select value={selectedMcpToolName} onChange={(event) => setSelectedMcpToolName(event.target.value)}>
                  <option value="">New schema...</option>
                  {mcpConnectorConfig?.tool_schemas
                    .filter((schema) => schema.server_id === selectedMcpConnectorId)
                    .map((schema) => (
                      <option key={`${schema.server_id}:${schema.tool_name}`} value={schema.tool_name}>
                        {schema.tool_name} / {schema.availability}
                      </option>
                    ))}
                </select>
              </label>
              <label>
                Tool name
                <input
                  value={mcpToolSchemaForm.toolName}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, toolName: event.target.value })}
                />
              </label>
              <label>
                Title
                <input
                  value={mcpToolSchemaForm.title}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, title: event.target.value })}
                />
              </label>
              <label>
                Review status
                <select
                  value={mcpToolSchemaForm.reviewStatus}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, reviewStatus: event.target.value })}
                >
                  {MCP_SCHEMA_REVIEW_STATUSES.map((status) => (
                    <option key={status} value={status}>
                      {status}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Tool roles
                <input
                  value={mcpToolSchemaForm.allowedAgentRoles}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, allowedAgentRoles: event.target.value })}
                />
              </label>
              <label>
                Tool phases
                <input
                  value={mcpToolSchemaForm.phases}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, phases: event.target.value })}
                />
              </label>
              <label>
                Tool risk
                <select
                  value={mcpToolSchemaForm.riskLevel}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, riskLevel: event.target.value })}
                >
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                </select>
              </label>
            </div>
            <label>
              Description
              <textarea
                value={mcpToolSchemaForm.description}
                onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, description: event.target.value })}
              />
            </label>
            <label>
              Input schema JSON
              <textarea
                spellCheck={false}
                value={mcpToolSchemaForm.inputSchemaJson}
                onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, inputSchemaJson: event.target.value })}
              />
            </label>
            <label>
              Output schema JSON
              <textarea
                spellCheck={false}
                value={mcpToolSchemaForm.outputSchemaJson}
                onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, outputSchemaJson: event.target.value })}
              />
            </label>
            <div className="checkbox-row">
              <label>
                <input
                  type="checkbox"
                  checked={mcpToolSchemaForm.exposeToLlm}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, exposeToLlm: event.target.checked })}
                />
                Expose schema to LLM
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={mcpToolSchemaForm.requiresHumanGate}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, requiresHumanGate: event.target.checked })}
                />
                Requires Human Gate
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={mcpToolSchemaForm.requiresPolicyDecision}
                  onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, requiresPolicyDecision: event.target.checked })}
                />
                Requires Policy decision
              </label>
            </div>
            <label>
              Tool schema notes
              <textarea
                value={mcpToolSchemaForm.notes}
                onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, notes: event.target.value })}
              />
            </label>
            <div className="button-row">
              <button onClick={() => runAction(importMcpToolSchema, "Import MCP tool schema failed")}>Import schema</button>
              <button onClick={() => runAction(reviewMcpToolSchema, "Review MCP tool schema failed")}>Review schema</button>
              <button onClick={() => runAction(deleteMcpToolSchema, "Delete MCP tool schema failed")}>Delete schema</button>
            </div>
            {selectedMcpToolSchema ? (
              <div className="callout">
                <div className="worker-report-head">
                  <strong>{selectedMcpToolSchema.tool_name}</strong>
                  <Badge tone={mcpToolSchemaTone(selectedMcpToolSchema)}>{selectedMcpToolSchema.availability}</Badge>
                </div>
                <p className="muted">
                  hash {compact(selectedMcpToolSchema.schema_hash, 24)} · imported by {selectedMcpToolSchema.imported_by} · reviewed{" "}
                  {selectedMcpToolSchema.reviewed_by || "-"}
                </p>
                <ul className="compact-list">
                  {selectedMcpToolSchema.checks.slice(0, 4).map((check) => (
                    <li key={check.check_id}>
                      <strong>{check.check_id}</strong>{" "}
                      <Badge tone={check.status === "ok" ? "ok" : check.status === "blocked" ? "danger" : "warn"}>{check.status}</Badge>
                      <br />
                      <span className="muted">{compact(check.summary, 150)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            <details>
              <summary>External MCP tool call</summary>
              <p className="muted">
                Calls go through the explicit external MCP channel, not the native Kali Tool Runtime. Default dry-run checks
                connector/schema/role/phase gates without sending tools/call.
              </p>
              <div className="form-grid two-col">
                <label>
                  Agent role
                  <select
                    value={mcpToolCallForm.agentRole}
                    onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, agentRole: event.target.value })}
                  >
                    {MCP_AGENT_ROLES.map((role) => (
                      <option key={role} value={role}>
                        {role}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Current phase
                  <input
                    value={mcpToolCallForm.currentPhase}
                    onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, currentPhase: event.target.value })}
                  />
                </label>
                <label>
                  Timeout seconds
                  <input
                    type="number"
                    min="1"
                    max="120"
                    value={mcpToolCallForm.timeoutSeconds}
                    onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, timeoutSeconds: event.target.value })}
                  />
                </label>
                <label>
                  Reason
                  <input
                    value={mcpToolCallForm.reason}
                    onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, reason: event.target.value })}
                  />
                </label>
              </div>
              <label>
                Arguments JSON
                <textarea
                  spellCheck={false}
                  value={mcpToolCallForm.argumentsJson}
                  onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, argumentsJson: event.target.value })}
                />
              </label>
              <div className="checkbox-row">
                <label>
                  <input
                    type="checkbox"
                    checked={mcpToolCallForm.dryRun}
                    onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, dryRun: event.target.checked })}
                  />
                  Dry-run only
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={mcpToolCallForm.confirmed}
                    onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, confirmed: event.target.checked })}
                  />
                  Confirm external side effects
                </label>
              </div>
              <div className="button-row">
                <button onClick={() => runAction(callExternalMcpTool, "External MCP tool call failed")}>
                  {mcpToolCallForm.dryRun ? "Preview external MCP call" : "Call approved external MCP tool"}
                </button>
              </div>
              {mcpToolCallResult ? (
                <div className="callout">
                  <div className="worker-report-head">
                    <strong>{mcpToolCallResult.tool_id}</strong>
                    <Badge tone={mcpExternalCallTone(mcpToolCallResult.status)}>{mcpToolCallResult.status}</Badge>
                  </div>
                  <div className="summary-strip">
                    <span>{mcpToolCallResult.decision}</span>
                    <span>{mcpToolCallResult.callable ? "callable" : "not callable"}</span>
                    <span>{mcpToolCallResult.dry_run ? "dry-run" : "tools/call sent"}</span>
                    <span>{String(mcpToolCallResult.metrics.duration_ms || 0)} ms</span>
                  </div>
                  {mcpToolCallResult.error ? <p className="warning-box">{mcpToolCallResult.error}</p> : null}
                  <ul className="compact-list">
                    {mcpToolCallResult.checks.slice(0, 5).map((check) => (
                      <li key={check.check_id}>
                        <strong>{check.check_id}</strong>{" "}
                        <Badge tone={check.status === "ok" ? "ok" : check.status === "blocked" ? "danger" : "warn"}>{check.status}</Badge>
                        <br />
                        <span className="muted">{compact(check.summary, 150)}</span>
                        {check.status !== "ok" && check.remediation ? (
                          <>
                            <br />
                            <span className="muted">Fix: {compact(check.remediation, 150)}</span>
                          </>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                  {mcpToolCallResult.response_preview ? (
                    <pre className="json-view">{compact(mcpToolCallResult.response_preview, 1800)}</pre>
                  ) : null}
                </div>
              ) : (
                <Empty>No external MCP call preview yet.</Empty>
              )}
            </details>
          </details>
        </Panel>

        <Panel title="Flow State" eyebrow="Supervisor guidance" span="span-8">
          {flowState ? (
            <>
              <FlowRibbon flowState={flowState} />
              <div className="summary-strip">
                <Badge tone={flowState.ready_for_handoff ? "ok" : "warn"}>{flowState.current_phase}</Badge>
                <span>{String(flowState.metrics.asset_count || 0)} assets</span>
                <span>{String(flowState.metrics.handoff_ready_asset_count || 0)} handoff-ready</span>
                <span>{String(flowState.metrics.host_run_count || 0)} host runs</span>
              </div>
              <div className="callout">
                <div className="worker-report-head">
                  <strong>Agent Guidance / Autonomy Envelope</strong>
                  {agentContext ? (
                    <Badge tone={agentContext.guidance_policy.autonomy_mode === "lab_expansive" ? "ok" : "ready"}>
                      {agentContext.guidance_policy.autonomy_mode}
                    </Badge>
                  ) : (
                    <Badge tone="neutral">not loaded</Badge>
                  )}
                </div>
                <p className="muted">{agentContextNotice}</p>
                <div className="form-grid compact-form">
                  <label>
                    Autonomy mode
                    <select value={agentAutonomyOverride} onChange={(event) => setAgentAutonomyOverride(event.target.value)}>
                      {AUTONOMY_MODES.map((mode) => (
                        <option key={mode} value={mode}>
                          {mode}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
                <div className="button-row">
                  <button onClick={() => runAction(loadAgentGuidanceContext, "Load Agent guidance failed")}>
                    Load Agent guidance
                  </button>
                  <button onClick={() => runAction(inspectAgentToolCatalog, "Inspect Agent tools failed")}>
                    Refresh tool catalog
                  </button>
                </div>
                {activeAgentToolCatalog ? (
                  <div className="callout">
                    <div className="worker-report-head">
                      <strong>Tool capability catalog</strong>
                      <Badge tone={activeAgentToolCatalog.unavailable_tools.length ? "warn" : "ok"}>
                        {activeAgentToolCatalog.callable_tools.length} callable
                      </Badge>
                    </div>
                    <div className="summary-strip">
                      <span>{activeAgentToolCatalog.agent_role}</span>
                      <span>{activeAgentToolCatalog.current_phase}</span>
                      <span>runtime {compact(activeAgentToolCatalog.tool_runtime_model, 38)}</span>
                      <span>built-in FC {activeAgentToolCatalog.bootstrap_tools.length}</span>
                      <span>native {activeAgentToolCatalog.callable_tools.length}</span>
                      <span>
                        external MCP{" "}
                        {String(activeAgentToolCatalog.metrics.enabled_external_mcp_server_count || 0)}/
                        {activeAgentToolCatalog.external_mcp_servers.length}
                      </span>
                      <span>approved MCP tools {String(activeAgentToolCatalog.metrics.approved_external_mcp_tool_count || 0)}</span>
                      <span>missing {activeAgentToolCatalog.unavailable_tools.length}</span>
                      <span>unregistered {activeAgentToolCatalog.available_unregistered.length}</span>
                    </div>
                    <p className="muted">
                      Tools path {compact(activeAgentToolCatalog.tools_path, 48)} · MCP connectors{" "}
                      {compact(activeAgentToolCatalog.mcp_servers_path, 48)}
                    </p>
                    <p className="muted">{compact(activeAgentToolCatalog.discovery_strategy, 260)}</p>
                    <div className="two-column-list">
                      <div>
                        <h4>Native callable now</h4>
                        <ul className="compact-list">
                          {activeAgentToolCatalog.callable_tools.slice(0, 6).map((tool) => (
                            <li key={tool.tool_id}>
                              <strong>{tool.tool_id}</strong>{" "}
                              <Badge tone={tool.risk_level === "high" ? "warn" : "ready"}>{tool.tool_group}</Badge>
                              <br />
                              <span className="muted">
                                {tool.binary} / {tool.tool_interface} / {tool.transport} / owner={tool.execution_owner}
                                {tool.requires_human_gate ? " / human gate" : ""}
                              </span>
                            </li>
                          ))}
                          {!activeAgentToolCatalog.callable_tools.length ? <li>No callable target tools in this envelope.</li> : null}
                        </ul>
                      </div>
                      <div>
                        <h4>Missing or blocked</h4>
                        <ul className="compact-list">
                          {activeAgentToolCatalog.unavailable_tools.slice(0, 5).map((tool) => (
                            <li key={tool.tool_id}>
                              <strong>{tool.tool_id}</strong>{" "}
                              <Badge tone="warn">{tool.availability}</Badge>
                              <br />
                              <span className="muted">{compact(tool.repair_hint || tool.missing_reason || "-", 150)}</span>
                            </li>
                          ))}
                          {!activeAgentToolCatalog.unavailable_tools.length ? <li>No missing registered tools detected.</li> : null}
                        </ul>
                      </div>
                    </div>
                    <details>
                      <summary>External MCP connectors</summary>
                      <div className="two-column-list">
                        <div>
                          <h4>Configured servers</h4>
                          <ul className="compact-list">
                            {activeAgentToolCatalog.external_mcp_servers.slice(0, 6).map((server) => (
                              <li key={server.server_id}>
                                <strong>{server.server_id}</strong>{" "}
                                <Badge tone={server.enabled ? "ok" : "neutral"}>{server.enabled ? "enabled" : "disabled"}</Badge>{" "}
                                <Badge tone={server.availability === "configured" ? "ok" : "warn"}>{server.availability}</Badge>
                                <br />
                                <span className="muted">
                                  {server.transport} / roles {server.allowed_agent_roles.join(", ") || "any"} / risk {server.risk_level}
                                </span>
                              </li>
                            ))}
                            {!activeAgentToolCatalog.external_mcp_servers.length ? <li>No external MCP connector configured.</li> : null}
                          </ul>
                        </div>
                        <div>
                          <h4>Exposed MCP tools</h4>
                          <ul className="compact-list">
                            {activeAgentToolCatalog.external_mcp_tools.slice(0, 6).map((tool) => (
                              <li key={tool.tool_id}>
                                <strong>{tool.tool_id}</strong>{" "}
                                <Badge tone={tool.callable ? "ok" : "neutral"}>{tool.callable ? "callable" : tool.availability}</Badge>
                                <br />
                                <span className="muted">
                                  server={tool.external_mcp_server_id || "-"} / {tool.tool_group} / {tool.transport}
                                </span>
                              </li>
                            ))}
                            {!activeAgentToolCatalog.external_mcp_tools.length ? <li>No connector tools exposed in this envelope.</li> : null}
                          </ul>
                        </div>
                      </div>
                    </details>
                    <details>
                      <summary>Tool groups and prompt instructions</summary>
                      <div className="two-column-list">
                        <div>
                          <h4>Groups</h4>
                          <ul className="compact-list">
                            {activeAgentToolCatalog.group_summaries.slice(0, 8).map((group) => (
                              <li key={group.tool_group}>
                                <strong>{group.tool_group}</strong> {group.callable}/{group.total} callable
                                {group.missing ? ` / ${group.missing} missing` : ""}
                                <br />
                                <span className="muted">{group.examples.slice(0, 4).join(", ") || "-"}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                        <div>
                          <h4>Instructions</h4>
                          <ul className="compact-list">
                            {activeAgentToolCatalog.prompt_instructions.slice(0, 4).map((item) => (
                              <li key={item}>{compact(item, 180)}</li>
                            ))}
                            {activeAgentToolCatalog.warnings.slice(0, 3).map((item) => (
                              <li key={item}>
                                <Badge tone="warn">warning</Badge> {compact(item, 160)}
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </details>
                  </div>
                ) : null}
                {agentContext ? (
                  <>
                    <div className="summary-strip">
                      <span>{agentContext.agent_role}</span>
                      <span>{agentContext.current_phase}</span>
                      <span>{agentContext.target_asset_ids.length || 0} target asset(s)</span>
                      <span>{compact(agentContext.context_fingerprint, 18)}</span>
                      {agentContext.operator_intake ? <span>intake={compact(agentContext.operator_intake.plan_id, 14)}</span> : null}
                      <span>cache={agentContext.context_cache.enabled ? "on" : "off"}</span>
                      {agentContext.guidance_policy.operator_override ? (
                        <span>override={agentContext.guidance_policy.operator_override}</span>
                      ) : null}
                    </div>
                    {(agentContext.operator_intake || agentContext.conversation_tail.length > 0) && (
                      <div className="callout">
                        <strong>Intake memory</strong>
                        <p className="muted">
                          {agentContext.operator_intake
                            ? `${compact(agentContext.operator_intake.normalized_goal, 180)} / start=${agentContext.operator_intake.start_phase}`
                            : "No committed intake plan is attached."}
                        </p>
                        <p className="muted">
                          Cache {compact(agentContext.context_cache.cache_key, 48)} ·{" "}
                          {agentContext.context_cache.reusable_summaries.slice(0, 2).join(" / ")}
                        </p>
                        <ul className="compact-list">
                          {agentContext.conversation_tail.slice(-3).map((turn) => (
                            <li key={turn.turn_id}>
                              <strong>{turn.event_type}</strong> {compact(turn.summary, 130)}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {agentContext.runtime_context ? (
                      <div className="callout">
                        <strong>Runtime graph</strong>
                        <p className="muted">
                          task {compact(agentContext.runtime_context.current_task_id, 24)} · session{" "}
                          {compact(agentContext.runtime_context.session_id, 24)} · worker{" "}
                          {agentContext.runtime_context.worker_kind} · window{" "}
                          {agentContext.runtime_context.context_window.overflow_state} · retained{" "}
                          {agentContext.runtime_context.context_window.retained_tokens}/
                          {agentContext.runtime_context.context_window.max_context_tokens}
                        </p>
                        <div className="two-column-list">
                          <div>
                            <h4>Worker plan</h4>
                            <ul className="compact-list">
                              {agentContext.runtime_context.worker_plan.slice(0, 4).map((worker) => (
                                <li key={worker.worker_id}>
                                  <strong>{worker.worker_kind}</strong> <Badge tone={worker.status}>{worker.status}</Badge>
                                  <br />
                                  <span className="muted">{compact(worker.next_action, 130)}</span>
                                </li>
                              ))}
                            </ul>
                          </div>
                          <div>
                            <h4>Compression hints</h4>
                            <ul className="compact-list">
                              {agentContext.runtime_context.context_window.deferred_resource_hints.slice(0, 3).map((hint) => (
                                <li key={hint}>{compact(hint, 150)}</li>
                              ))}
                            </ul>
                          </div>
                        </div>
                      </div>
                    ) : null}
                    {agentContext.tool_result_envelopes.length ? (
                      <div className="proposal-box">
                        <div className="worker-report-head">
                          <strong>Tool result envelopes</strong>
                          <Badge
                            tone={
                              agentContext.tool_result_envelopes.some((item) => item.freshness !== "fresh")
                                ? "warn"
                                : "ok"
                            }
                          >
                            {agentContext.tool_result_envelopes.length} recent
                          </Badge>
                        </div>
                        <p className="muted">
                          LLM 优先消费这些压缩后的工具事实；原始 stdout/stderr 通过 artifact/resource hint 按需读取。
                        </p>
                        <ul className="compact-list">
                          {agentContext.tool_result_envelopes.slice(0, 5).map((envelope) => {
                            const firstResourceUri =
                              envelope.resource_hints[0]?.uri || envelope.artifact_refs[0]?.artifact_uri || "";
                            return (
                              <li key={envelope.envelope_id}>
                                <strong>{envelope.tool_id}</strong>{" "}
                                <Badge tone={envelope.status === "success" ? "ok" : envelope.status}>
                                  {envelope.status}
                                </Badge>{" "}
                                <Badge tone={envelope.freshness === "fresh" ? "ok" : "warn"}>{envelope.freshness}</Badge>
                                <br />
                                <span className="muted">
                                  {envelope.tool_family} · {compact(envelope.summary, 150)}
                                </span>
                                <br />
                                <span className="muted">
                                  refs: {envelope.resource_hints.slice(0, 2).map((hint) => compact(hint.uri, 42)).join(" / ") ||
                                    envelope.artifact_refs.slice(0, 2).map((artifact) => compact(artifact.artifact_uri, 42)).join(" / ") ||
                                    "deferred by context policy"}
                                </span>
                                {firstResourceUri ? (
                                  <span>
                                    <button
                                      className="mini"
                                      disabled={resourceReadBusyUri === `head:${firstResourceUri}`}
                                      onClick={() => safe(readAgentResource(firstResourceUri, "head"))}
                                    >
                                      read head
                                    </button>
                                    <button
                                      className="mini"
                                      disabled={resourceReadBusyUri === `tail:${firstResourceUri}`}
                                      onClick={() => safe(readAgentResource(firstResourceUri, "tail"))}
                                    >
                                      read tail
                                    </button>
                                  </span>
                                ) : null}
                              </li>
                            );
                          })}
                        </ul>
                        {resourceReadResult ? (
                          <details>
                            <summary>
                              Last resource read: {resourceReadResult.status} · {compact(resourceReadResult.uri, 72)}
                            </summary>
                            <p className="muted">
                              {resourceReadResult.mode} · lines {resourceReadResult.returned_line_start || "-"}-
                              {resourceReadResult.returned_line_end || "-"} · {resourceReadResult.byte_count} bytes ·{" "}
                              {resourceReadResult.artifact_hash ? compact(resourceReadResult.artifact_hash, 24) : "no hash"}
                            </p>
                            {resourceReadResult.warnings.length ? (
                              <ul className="compact-list">
                                {resourceReadResult.warnings.slice(0, 4).map((warning) => (
                                  <li key={warning}>{compact(warning, 160)}</li>
                                ))}
                              </ul>
                            ) : null}
                            <pre>{compact(resourceReadResult.text || JSON.stringify(resourceReadResult.json_value || {}, null, 2), 1600)}</pre>
                          </details>
                        ) : null}
                      </div>
                    ) : null}
                    <div className="two-column-list">
                      <div>
                        <h4>Hard boundaries</h4>
                        <ul className="compact-list">
                          {agentContext.guidance_policy.hard_boundaries.slice(0, 3).map((item) => (
                            <li key={item}>{compact(item, 120)}</li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <h4>Soft constraints</h4>
                        <ul className="compact-list">
                          {agentContext.guidance_policy.soft_constraints.slice(0, 4).map((item) => (
                            <li key={item}>{compact(item, 120)}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                    <div className="two-column-list">
                      <div>
                        <h4>Stall recovery</h4>
                        <ul className="compact-list">
                          {agentContext.guidance_policy.stall_recovery_actions.slice(0, 3).map((item) => (
                            <li key={item}>{compact(item, 120)}</li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <h4>Drift signals</h4>
                        <ul className="compact-list">
                          {agentContext.guidance_policy.drift_signals.slice(0, 3).map((item) => (
                            <li key={item}>{compact(item, 120)}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                    <p className="muted">
                      Exploration budget:{" "}
                      {Object.entries(agentContext.guidance_policy.exploration_budget)
                        .slice(0, 5)
                        .map(([key, value]) => `${key}=${String(value)}`)
                        .join(" / ")}
                    </p>
                    <div className="proposal-box">
                      <div className="worker-report-head">
                        <strong>Agent context plan</strong>
                        <Badge tone={agentContext.context_plan.warnings.length ? "warn" : "ok"}>
                          {agentContext.context_plan.retrieval_lanes.map((lane) => `${lane.lane}:${lane.status}`).join(" / ")}
                        </Badge>
                      </div>
                      <p className="muted">{compact(agentContext.context_plan.planner_strategy, 260)}</p>
                      <div className="two-column-list">
                        <div>
                          <h4>Tool preflight</h4>
                          <ul className="compact-list">
                            <li>Native callable: {agentContext.context_plan.tool_preflight.native_callable_tool_ids.length}</li>
                            <li>External MCP: {agentContext.context_plan.tool_preflight.external_mcp_tool_ids.length}</li>
                            <li>
                              Missing required:{" "}
                              {agentContext.context_plan.tool_preflight.missing_required_tool_ids.slice(0, 5).join(", ") || "none"}
                            </li>
                            <li>Gated: {agentContext.context_plan.tool_preflight.gated_tool_ids.slice(0, 5).join(", ") || "none"}</li>
                          </ul>
                        </div>
                        <div>
                          <h4>LLM contract</h4>
                          <ul className="compact-list">
                            {agentContext.context_plan.llm_contract.must_do.slice(0, 3).map((item) => (
                              <li key={item}>{compact(item, 130)}</li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    </div>
                    {agentContext.framework_context_assembly ? (
                      <div className="proposal-box">
                        <div className="worker-report-head">
                          <strong>Framework context assembly</strong>
                          <Badge tone={agentContext.framework_context_assembly.warnings.length ? "warn" : "ok"}>
                            {compact(agentContext.framework_context_assembly.context_fingerprint, 18)}
                          </Badge>
                        </div>
                        <p className="muted">
                          This is the LangChain/LCEL assembled prompt + RAG + Skill + Tool Runtime envelope that workers and the Host
                          bridge should consume.
                        </p>
                        <div className="two-column-list">
                          <div>
                            <h4>Tool contract</h4>
                            <ul className="compact-list">
                              <li>
                                Native callable:{" "}
                                {agentContext.framework_context_assembly.tool_contract.native_callable_tool_ids?.length ?? 0}
                              </li>
                              <li>
                                External MCP:{" "}
                                {agentContext.framework_context_assembly.tool_contract.external_mcp_tool_ids?.length ?? 0}
                              </li>
                              <li>
                                Missing:{" "}
                                {agentContext.framework_context_assembly.tool_contract.missing_required_tool_ids
                                  ?.slice(0, 5)
                                  .join(", ") || "none"}
                              </li>
                              <li>
                                Gated:{" "}
                                {agentContext.framework_context_assembly.tool_contract.gated_tool_ids?.slice(0, 5).join(", ") ||
                                  "none"}
                              </li>
                            </ul>
                          </div>
                          <div>
                            <h4>Context + citations</h4>
                            <ul className="compact-list">
                              <li>
                                Sections:{" "}
                                {Object.keys(agentContext.framework_context_assembly.context_sections).slice(0, 6).join(", ") ||
                                  "none"}
                              </li>
                              <li>Retrieved docs: {agentContext.framework_context_assembly.retrieval_documents.length}</li>
                              <li>Citations: {agentContext.framework_context_assembly.citations.length}</li>
                              <li>
                                Compression:{" "}
                                {compact(
                                  String(objectValue(agentContext.framework_context_assembly.compression_policy)?.strategy || "default"),
                                  80,
                                )}
                              </li>
                            </ul>
                          </div>
                        </div>
                        {agentContext.framework_context_assembly.warnings.length ? (
                          <ul className="compact-list">
                            {agentContext.framework_context_assembly.warnings.slice(0, 4).map((warning) => (
                              <li key={warning}>
                                <Badge tone="warn">warning</Badge> {compact(warning, 180)}
                              </li>
                            ))}
                          </ul>
                        ) : null}
                        <details>
                          <summary>Model-facing prompt previews</summary>
                          <pre>{compact(agentContext.framework_context_assembly.system_prompt, 1000)}</pre>
                          <pre>{compact(agentContext.framework_context_assembly.task_prompt, 1200)}</pre>
                        </details>
                      </div>
                    ) : (
                      <div className="warning-box">
                        Framework context assembly is not available. Install the LangChain dependencies before treating this context as
                        the production model-facing envelope.
                      </div>
                    )}
                    <details>
                      <summary>Prompt and transition brief</summary>
                      <div className="two-column-list">
                        <div>
                          <h4>Allowed transitions</h4>
                          <ul className="compact-list">
                            {agentContext.guidance_policy.allowed_state_transitions.slice(0, 4).map((item) => (
                              <li key={item}>{compact(item, 140)}</li>
                            ))}
                          </ul>
                        </div>
                        <div>
                          <h4>Transition evidence</h4>
                          <ul className="compact-list">
                            {agentContext.guidance_policy.transition_evidence.slice(0, 4).map((item) => (
                              <li key={item}>{compact(item, 140)}</li>
                            ))}
                          </ul>
                        </div>
                      </div>
                      <pre>{compact(agentContext.prompt_brief.task_prompt, 1200)}</pre>
                    </details>
                  </>
                ) : null}
                <div className="proposal-box">
                  <div className="worker-report-head">
                    <strong>Proposal pre-flight</strong>
                    {proposalEvaluation ? <Badge tone={proposalEvaluation.decision === "allow" ? "ok" : "warn"}>{proposalEvaluation.decision}</Badge> : null}
                  </div>
                  <div className="form-grid three-col">
                    <label>
                      Tool group
                      <input
                        value={proposalForm.toolGroup}
                        onChange={(event) => setProposalForm({ ...proposalForm, toolGroup: event.target.value })}
                      />
                    </label>
                    <label>
                      Tool name
                      <input
                        value={proposalForm.toolName}
                        onChange={(event) => setProposalForm({ ...proposalForm, toolName: event.target.value })}
                      />
                    </label>
                    <label>
                      Claim level
                      <select
                        value={proposalForm.claimLevel}
                        onChange={(event) => setProposalForm({ ...proposalForm, claimLevel: event.target.value })}
                      >
                        {CLAIM_LEVELS.map((level) => (
                          <option key={level} value={level}>
                            {level}
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <div className="form-grid two-col">
                    <label>
                      Target value
                      <input
                        placeholder="optional host/IP/URL"
                        value={proposalForm.targetValue}
                        onChange={(event) => setProposalForm({ ...proposalForm, targetValue: event.target.value })}
                      />
                    </label>
                    <label>
                      Risk tags
                      <input
                        placeholder="rce, session, impact"
                        value={proposalForm.riskTags}
                        onChange={(event) => setProposalForm({ ...proposalForm, riskTags: event.target.value })}
                      />
                    </label>
                  </div>
                  <label>
                    Intended transition
                    <input
                      placeholder="e.g. proof_loop -> command_primitive"
                      value={proposalForm.intendedTransition}
                      onChange={(event) => setProposalForm({ ...proposalForm, intendedTransition: event.target.value })}
                    />
                  </label>
                  <div className="checkbox-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={proposalForm.requiresTargetFacingExecution}
                        onChange={(event) =>
                          setProposalForm({ ...proposalForm, requiresTargetFacingExecution: event.target.checked })
                        }
                      />
                      target-facing
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={proposalForm.usesCredentials}
                        onChange={(event) => setProposalForm({ ...proposalForm, usesCredentials: event.target.checked })}
                      />
                      credentials
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={proposalForm.mayCreateImpact}
                        onChange={(event) => setProposalForm({ ...proposalForm, mayCreateImpact: event.target.checked })}
                      />
                      impact
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={proposalForm.scopeExpansionRequested}
                        onChange={(event) =>
                          setProposalForm({ ...proposalForm, scopeExpansionRequested: event.target.checked })
                        }
                      />
                      scope expansion
                    </label>
                  </div>
                  <button onClick={() => runAction(evaluateAgentProposal, "Evaluate proposal failed")}>
                    Evaluate proposal
                  </button>
                  {proposalEvaluation ? (
                    <div className="retry-preview">
                      {proposalEvaluation.resolved_tool ? (
                        <div className="summary-strip">
                          <span>tool={proposalEvaluation.resolved_tool.tool_id}</span>
                          <span>{proposalEvaluation.resolved_tool.source}</span>
                          <span>{proposalEvaluation.resolved_tool.binary}</span>
                          <span>{proposalEvaluation.resolved_tool.tool_group}</span>
                          <span>{proposalEvaluation.resolved_tool.availability}</span>
                        </div>
                      ) : proposalForm.toolName.trim() ? (
                        <p className="muted">No exact catalog tool matched this proposal name.</p>
                      ) : null}
                      <p>
                        <strong>{proposalEvaluation.action_cue}</strong> · {proposalEvaluation.prompt_hint}
                      </p>
                      <div className="two-column-list">
                        <div>
                          <h4>Reasons</h4>
                          <ul className="compact-list">
                            {proposalEvaluation.reasons.slice(0, 4).map((item) => (
                              <li key={item}>{compact(item, 140)}</li>
                            ))}
                          </ul>
                        </div>
                        <div>
                          <h4>Next repair/evidence</h4>
                          <ul className="compact-list">
                            {[...proposalEvaluation.required_evidence, ...proposalEvaluation.recommended_repair_actions]
                              .slice(0, 4)
                              .map((item) => (
                                <li key={item}>{compact(item, 140)}</li>
                              ))}
                          </ul>
                        </div>
                      </div>
                    </div>
                  ) : null}
                </div>
              </div>
              {flowState.blockers.length > 0 && (
                <div className="warning-box">
                  {flowState.blockers.map((blocker) => (
                    <p key={blocker}>{blocker}</p>
                  ))}
                </div>
              )}
              <div className="flow-layout">
                <ol className="flow-steps">
                  {flowState.steps.map((step) => (
                    <li key={step.step_id}>
                      <Badge tone={step.status}>{step.status}</Badge>
                      <strong>{step.title}</strong>
                      <span>{step.detail}</span>
                    </li>
                  ))}
                </ol>
                <div className="recommendations">
                  <h3>Next safe actions</h3>
                  {flowState.recommended_actions.length ? (
                    <ul>
                      {flowState.recommended_actions.map((action) => (
                        <li key={action}>{action}</li>
                      ))}
                    </ul>
                  ) : (
                    <Empty>No recommendation yet.</Empty>
                  )}
                </div>
              </div>
            </>
          ) : (
            <Empty>Create an engagement to see stage gates and recommended actions.</Empty>
          )}
        </Panel>

        <Panel title="Agent Framework Graph" eyebrow="LangGraph state + checkpoints" span="span-4">
          <div className="summary-strip">
            <Badge tone={agentFramework?.status.ready ? "ok" : "warn"}>
              {agentFramework?.status.ready ? "framework ready" : "framework partial"}
            </Badge>
            <span>{agentFramework?.graph.nodes.length || 0} main nodes</span>
            <span>{agentFramework?.host_graph.nodes.length || 0} host nodes</span>
            <span>{agentFrameworkState?.global_state.current_node || "no state"}</span>
          </div>
          <p className="muted">{agentFrameworkNotice}</p>
          {agentFramework ? (
            <div className="compact-list">
              {agentFramework.status.components.map((component) => (
                <p key={component.name}>
                  <strong>{component.name}</strong>{" "}
                  <Badge tone={component.status === "ready" ? "ok" : component.required ? "warn" : "neutral"}>
                    {component.status}
                  </Badge>
                  <span>{component.version || component.remediation || component.purpose}</span>
                </p>
              ))}
            </div>
          ) : (
            <Empty>Framework overview has not loaded yet.</Empty>
          )}
          {agentFrameworkState ? (
            <div className="callout">
              <div className="worker-report-head">
                <strong>{agentFrameworkState.global_state.current_phase}</strong>
                <Badge tone={agentFrameworkState.global_state.blockers.length ? "warn" : "ok"}>
                  {agentFrameworkState.global_state.blockers.length} blocker(s)
                </Badge>
              </div>
              <div className="summary-strip">
                <span>{agentFrameworkState.metrics.candidate_asset_count || 0} candidate</span>
                <span>{agentFrameworkState.metrics.approved_asset_count || 0} approved</span>
                <span>{agentFrameworkState.metrics.host_run_count || 0} host runs</span>
                <span>{agentFrameworkState.metrics.evidence_ref_count || 0} evidence</span>
                <span>{agentFrameworkState.metrics.knowledge_ref_count || 0} knowledge</span>
                <span>{agentFrameworkState.metrics.skill_ref_count || 0} skills</span>
              </div>
              <p className="muted">{compact(agentFrameworkState.global_state.next_action, 220)}</p>
              <p className="muted">Context cache: {compact(agentFrameworkState.global_state.context_cache_key, 42)}</p>
              {agentFrameworkState.global_state.blockers.length ? (
                <ul className="compact-list">
                  {agentFrameworkState.global_state.blockers.map((blocker) => (
                    <li key={blocker}>{blocker}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : (
            <Empty>Select an engagement to derive NetSecAgentGlobalState.</Empty>
          )}
          <div className="form-grid one-col">
            <label>
              Dry-run goal override
              <input
                value={agentFrameworkRunForm.explicitGoal}
                onChange={(event) => setAgentFrameworkRunForm({ ...agentFrameworkRunForm, explicitGoal: event.target.value })}
                placeholder="Optional: describe what the graph should continue from here"
              />
            </label>
            <label>
              Approved interrupt IDs
              <input
                value={agentFrameworkRunForm.approvedInterruptIds}
                onChange={(event) =>
                  setAgentFrameworkRunForm({ ...agentFrameworkRunForm, approvedInterruptIds: event.target.value })
                }
                placeholder="e.g. approve_assets, select_stage2_targets"
              />
            </label>
            <div className="form-grid two-col">
              <label>
                Max nodes
                <input
                  type="number"
                  min="1"
                  max="100"
                  value={agentFrameworkRunForm.maxNodes}
                  onChange={(event) => setAgentFrameworkRunForm({ ...agentFrameworkRunForm, maxNodes: event.target.value })}
                />
              </label>
              <label>
                Branch ID
                <input
                  value={agentFrameworkRunForm.branchId}
                  onChange={(event) => setAgentFrameworkRunForm({ ...agentFrameworkRunForm, branchId: event.target.value })}
                  placeholder="blank = main"
                />
              </label>
            </div>
            <label className="checkbox-inline">
              <input
                type="checkbox"
                checked={agentFrameworkRunForm.requireLangGraph}
                onChange={(event) =>
                  setAgentFrameworkRunForm({ ...agentFrameworkRunForm, requireLangGraph: event.target.checked })
                }
              />
              Require real LangGraph dependency
            </label>
            <label className="checkbox-inline">
              <input
                type="checkbox"
                checked={agentFrameworkRunForm.runSafeWorkerLoop}
                onChange={(event) =>
                  setAgentFrameworkRunForm({ ...agentFrameworkRunForm, runSafeWorkerLoop: event.target.checked })
                }
              />
              After production graph, run bounded safe worker loop
            </label>
            {agentFrameworkRunForm.runSafeWorkerLoop ? (
              <div className="form-grid two-col">
                <label>
                  Safe loop rounds
                  <input
                    type="number"
                    min="1"
                    max="12"
                    value={agentFrameworkRunForm.safeWorkerLoopRounds}
                    onChange={(event) =>
                      setAgentFrameworkRunForm({ ...agentFrameworkRunForm, safeWorkerLoopRounds: event.target.value })
                    }
                  />
                </label>
                <label>
                  Tasks per round
                  <input
                    type="number"
                    min="1"
                    max="16"
                    value={agentFrameworkRunForm.safeWorkerLoopMaxTasks}
                    onChange={(event) =>
                      setAgentFrameworkRunForm({ ...agentFrameworkRunForm, safeWorkerLoopMaxTasks: event.target.value })
                    }
                  />
                </label>
                <label className="checkbox-inline">
                  <input
                    type="checkbox"
                    checked={agentFrameworkRunForm.safeWorkerLoopDryRun}
                    onChange={(event) =>
                      setAgentFrameworkRunForm({ ...agentFrameworkRunForm, safeWorkerLoopDryRun: event.target.checked })
                    }
                  />
                  Safe loop dry-run
                </label>
                <label className="checkbox-inline">
                  <input
                    type="checkbox"
                    checked={agentFrameworkRunForm.safeWorkerLoopIncludePlanned}
                    onChange={(event) =>
                      setAgentFrameworkRunForm({ ...agentFrameworkRunForm, safeWorkerLoopIncludePlanned: event.target.checked })
                    }
                  />
                  Include planned tasks
                </label>
              </div>
            ) : null}
          </div>
          <div className="button-row">
            <button onClick={() => runAction(dryRunAgentFrameworkGraph, "Agent graph dry-run failed")}>
              Dry-run graph from engagement
            </button>
            <button className="primary" onClick={() => runAction(runAgentFrameworkGraph, "Agent graph production run failed")}>
              Run graph + materialize tasks
            </button>
          </div>
          {lastAgentFrameworkRun ? (
            <div className="callout">
              <div className="worker-report-head">
                <strong>{lastAgentFrameworkRun.graph_run.run_id}</strong>
                <Badge tone={lastAgentFrameworkRun.graph_run.status === "completed" ? "ok" : "warn"}>
                  {lastAgentFrameworkRun.graph_run.status}
                </Badge>
              </div>
              <p className="muted">
                {lastAgentFrameworkRun.graph_run.backend} / {lastAgentFrameworkRun.graph_run.dry_run ? "dry-run" : "production-plan"} /{" "}
                {lastAgentFrameworkRun.graph_run.node_runs.length} node run(s) /{" "}
                {lastAgentFrameworkRun.graph_run.checkpoints.length} checkpoint(s)
              </p>
              {lastAgentFrameworkRun.post_graph_dispatch ? (
                <div className="callout">
                  <div className="worker-report-head">
                    <strong>Post-graph safe worker loop</strong>
                    <Badge tone={lastAgentFrameworkRun.post_graph_dispatch.skipped ? "warn" : "ok"}>
                      {lastAgentFrameworkRun.post_graph_dispatch.skipped ? "skipped" : "linked"}
                    </Badge>
                  </div>
                  {lastAgentFrameworkRun.post_graph_dispatch.loop ? (
                    <>
                      <p className="muted">
                        {lastAgentFrameworkRun.post_graph_dispatch.loop.loop_id} /{" "}
                        {lastAgentFrameworkRun.post_graph_dispatch.loop.stop_reason} /{" "}
                        {lastAgentFrameworkRun.post_graph_dispatch.loop.metrics.executed_task_count || 0} executed task(s)
                      </p>
                      <p className="muted">{compact(lastAgentFrameworkRun.post_graph_dispatch.loop.decision.summary, 180)}</p>
                    </>
                  ) : (
                    <p className="muted">
                      {lastAgentFrameworkRun.post_graph_dispatch.skipped_reason || "Safe worker loop did not run."}
                    </p>
                  )}
                </div>
              ) : null}
              <ul className="compact-list">
                {lastAgentFrameworkRun.graph_run.node_runs.slice(0, 5).map((record) => (
                  <li key={`${record.node_id}-${record.checkpoint_id}`}>
                    <strong>{record.node_id}</strong>{" "}
                    <Badge tone={record.status === "completed" ? "ok" : "warn"}>{record.status}</Badge>
                    <br />
                    <span className="muted">{compact(record.checkpoint_id || record.phase, 100)}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          <details>
            <summary>Graph run history</summary>
            {agentFrameworkRuns.length ? (
              <ul className="compact-list">
                {agentFrameworkRuns.slice(0, 6).map((run) => (
                  <li key={run.run_id}>
                    <strong>{run.current_node || run.run_id}</strong>{" "}
                    <Badge tone={run.status === "completed" ? "ok" : "warn"}>{run.status}</Badge>
                    <br />
                    <span className="muted">
                      {compact(run.run_id, 20)} / {run.checkpoint_count} checkpoint(s) / {run.pending_interrupt_ids.length} interrupt(s)
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <Empty>No graph run history yet.</Empty>
            )}
          </details>
        </Panel>

        <Panel title="Agent Runtime Board" eyebrow="Tasks + sessions + context window" span="span-8">
          {agentRuntime ? (
            <>
              <div className="summary-strip">
                <Badge tone={agentRuntime.context_window.overflow_state === "ok" ? "ok" : "warn"}>
                  {agentRuntime.context_window.overflow_state}
                </Badge>
                <span>{agentRuntime.current_phase}</span>
                <span>{agentRuntime.tasks.length} tasks</span>
                <span>{String(agentRuntime.metrics.active_lease_count || 0)} active leases</span>
                <span>{String(agentRuntime.metrics.branched_task_count || 0)} branches</span>
                <span>{agentRuntime.sessions.length} sessions</span>
                <span>{agentRuntime.workers.length} workers</span>
                <span>{compact(agentRuntime.current_task_id, 18)}</span>
                <span>{selectedRuntimeTask ? compact(selectedRuntimeTask.task_id, 18) : "no selected task"}</span>
              </div>
              <div className="callout">
                <div className="worker-report-head">
                  <strong>Worker Pool Control</strong>
                  <div className="summary-strip">
                    <Badge
                      tone={
                        runtimeWorkerPool?.desired_state === "running"
                          ? "ok"
                          : runtimeWorkerPool?.desired_state === "paused"
                            ? "warn"
                            : "neutral"
                      }
                    >
                      {runtimeWorkerPool?.desired_state || "disabled"}
                    </Badge>
                    <span>{runtimeWorkerPool?.active_lease_count ?? 0} active leases</span>
                    <span>{runtimeWorkerPool?.open_task_count ?? 0} open tasks</span>
                    <span>{runtimeWorkerPool?.blocker_count ?? 0} blockers</span>
                    {runtimeWorkerPool?.latest_job ? <span>last {runtimeWorkerPool.latest_job.job_type}</span> : null}
                  </div>
                </div>
                <p className="muted">
                  {runtimeWorkerPool?.next_action ||
                    "Configure the desired worker-pool state. External worker-pool and agent-worker services can consume this policy, while the Web tick remains available for manual bounded runs."}
                </p>
                <RuntimeDecisionCard decision={runtimeWorkerPool?.latest_decision} compactMode />
                <div className="form-grid three-col">
                  <label>
                    Tick interval seconds
                    <input
                      type="number"
                      min="2"
                      max="3600"
                      value={runtimeWorkerPoolForm.tickIntervalSeconds}
                      onChange={(event) =>
                        setRuntimeWorkerPoolForm({ ...runtimeWorkerPoolForm, tickIntervalSeconds: event.target.value })
                      }
                    />
                  </label>
                  <label>
                    Pool notes
                    <input
                      value={runtimeWorkerPoolForm.notes}
                      onChange={(event) => setRuntimeWorkerPoolForm({ ...runtimeWorkerPoolForm, notes: event.target.value })}
                    />
                  </label>
                  <label>
                    Last tick
                    <input
                      value={
                        lastRuntimeWorkerPoolTick
                          ? `${lastRuntimeWorkerPoolTick.executed ? "executed" : "skipped"} ${lastRuntimeWorkerPoolTick.skipped_reason || lastRuntimeWorkerPoolTick.loop?.stop_reason || ""}`
                          : runtimeWorkerPool?.latest_tick_event
                            ? compact(runtimeWorkerPool.latest_tick_event.event_type, 48)
                            : "none"
                      }
                      readOnly
                    />
                  </label>
                </div>
                <div className="checkbox-row">
                  <label>
                    <input
                      type="checkbox"
                      checked={runtimeWorkerPoolForm.enabled}
                      onChange={(event) =>
                        setRuntimeWorkerPoolForm({
                          ...runtimeWorkerPoolForm,
                          enabled: event.target.checked,
                          paused: event.target.checked ? runtimeWorkerPoolForm.paused : true,
                        })
                      }
                    />
                    Enabled
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      checked={runtimeWorkerPoolForm.paused}
                      onChange={(event) => setRuntimeWorkerPoolForm({ ...runtimeWorkerPoolForm, paused: event.target.checked })}
                      disabled={!runtimeWorkerPoolForm.enabled}
                    />
                    Paused
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      checked={runtimeWorkerPoolForm.forceTick}
                      onChange={(event) => setRuntimeWorkerPoolForm({ ...runtimeWorkerPoolForm, forceTick: event.target.checked })}
                    />
                    Force manual tick
                  </label>
                </div>
                <div className="button-row">
                  <button className="primary" onClick={() => runAction(updateRuntimeWorkerPool, "Save worker pool failed")}>
                    Save pool policy
                  </button>
                  <button onClick={() => runAction(tickRuntimeWorkerPool, "Worker pool tick failed")}>
                    Tick worker pool
                  </button>
                </div>
                {runtimeWorkerPool?.latest_job ? (
                  <p className="muted">
                    Latest job {compact(runtimeWorkerPool.latest_job.job_id, 24)} ·{" "}
                    {runtimeWorkerPool.latest_job.executed_task_count}/{runtimeWorkerPool.latest_job.claimed_task_count} executed ·{" "}
                    {runtimeWorkerPool.latest_job.stop_reason || runtimeWorkerPool.latest_job.status}
                  </p>
                ) : null}
                <h3>External runners</h3>
                <div className="compact-list">
                  {runtimeWorkerPoolRunners.length ? (
                    runtimeWorkerPoolRunners.slice(0, 5).map((runner) => (
                      <p key={runner.runner_id}>
                        <Badge tone={runner.online ? "ok" : runner.status === "error" ? "danger" : "warn"}>
                          {runner.online ? "online" : runner.status}
                        </Badge>{" "}
                        <strong>{compact(runner.runner_id, 28)}</strong>
                        <span>
                          {runner.runner_kind || "worker_pool_runner"} · {runner.hostname || "unknown-host"}
                          {runner.process_id ? ` pid ${runner.process_id}` : ""} · ticks {runner.tick_count} / executed{" "}
                          {runner.executed_count} / skipped {runner.skipped_count} · last seen{" "}
                          {Math.round(runner.heartbeat_age_seconds)}s ago
                        </span>
                        {runner.runner_kind === "agent_worker_runner" ? (
                          <span>
                            {" "}
                            · LLM {runner.dry_run_llm ? "dry-run" : "real"} · tools{" "}
                            {runner.execute_tools ? "execute" : "dry-run"}
                            {runner.last_task_id ? ` · last task ${compact(runner.last_task_id, 18)} ${runner.last_task_status}` : ""}
                          </span>
                        ) : null}
                        {runner.message ? <span> · {runner.message}</span> : null}
                      </p>
                    ))
                  ) : (
                    <Empty>No external worker-pool runner heartbeat yet.</Empty>
                  )}
                </div>
                <details open={Boolean(workerPoolServicePreflight)}>
                  <summary>Service preflight</summary>
                  <p className="muted">
                    Read-only check for Kali user-service assets, env file, control-plane state, runner heartbeat and optional systemd
                    status. It does not start services, tick workers or touch targets.
                  </p>
                  <div className="form-grid three-col">
                    <label>
                      Repo root
                      <input
                        placeholder="blank = API working directory"
                        value={workerPoolPreflightForm.repoRoot}
                        onChange={(event) => setWorkerPoolPreflightForm({ ...workerPoolPreflightForm, repoRoot: event.target.value })}
                      />
                    </label>
                    <label>
                      Home dir
                      <input
                        placeholder="blank = current user home"
                        value={workerPoolPreflightForm.homeDir}
                        onChange={(event) => setWorkerPoolPreflightForm({ ...workerPoolPreflightForm, homeDir: event.target.value })}
                      />
                    </label>
                    <label>
                      Python bin
                      <input
                        placeholder="blank = repo/.venv/bin/python"
                        value={workerPoolPreflightForm.pythonBin}
                        onChange={(event) => setWorkerPoolPreflightForm({ ...workerPoolPreflightForm, pythonBin: event.target.value })}
                      />
                    </label>
                    <label>
                      Control plane URL
                      <input
                        value={workerPoolPreflightForm.controlPlaneUrl}
                        onChange={(event) =>
                          setWorkerPoolPreflightForm({ ...workerPoolPreflightForm, controlPlaneUrl: event.target.value })
                        }
                      />
                    </label>
                    <label>
                      Stale runner seconds
                      <input
                        type="number"
                        min="5"
                        max="86400"
                        value={workerPoolPreflightForm.staleAfterSeconds}
                        onChange={(event) =>
                          setWorkerPoolPreflightForm({ ...workerPoolPreflightForm, staleAfterSeconds: event.target.value })
                        }
                      />
                    </label>
                    <label>
                      Last result
                      <input
                        readOnly
                        value={
                          workerPoolServicePreflight
                            ? `${workerPoolServicePreflight.overall_status} / start=${String(
                                workerPoolServicePreflight.ready_for_service_start,
                              )} / bg=${String(workerPoolServicePreflight.ready_for_background_execution)}`
                            : "not checked"
                        }
                      />
                    </label>
                  </div>
                  <div className="checkbox-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={workerPoolPreflightForm.requireOnlineRunner}
                        onChange={(event) =>
                          setWorkerPoolPreflightForm({ ...workerPoolPreflightForm, requireOnlineRunner: event.target.checked })
                        }
                      />
                      Require online runner
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={workerPoolPreflightForm.checkSystemd}
                        onChange={(event) =>
                          setWorkerPoolPreflightForm({ ...workerPoolPreflightForm, checkSystemd: event.target.checked })
                        }
                      />
                      Check systemd user service
                    </label>
                  </div>
                  <div className="button-row">
                    <button onClick={() => runAction(runWorkerPoolServicePreflight, "Worker pool service preflight failed")}>
                      Run service preflight
                    </button>
                  </div>
                  {workerPoolServicePreflight ? (
                    <div className="callout">
                      <div className="worker-report-head">
                        <strong>Preflight summary</strong>
                        <Badge
                          tone={
                            workerPoolServicePreflight.overall_status === "ok"
                              ? "ok"
                              : workerPoolServicePreflight.overall_status === "blocked"
                                ? "danger"
                                : "warn"
                          }
                        >
                          {workerPoolServicePreflight.overall_status}
                        </Badge>
                      </div>
                      <div className="summary-strip">
                        <span>{workerPoolServicePreflight.checks.length} checks</span>
                        <span>blocked {String(workerPoolServicePreflight.metrics.blocked_count || 0)}</span>
                        <span>warn {String(workerPoolServicePreflight.metrics.warning_count || 0)}</span>
                        <span>online runners {String(workerPoolServicePreflight.metrics.online_runner_count || 0)}</span>
                        <span>policy {String(workerPoolServicePreflight.metrics.worker_pool_desired_state || "-")}</span>
                      </div>
                      <ul className="compact-list">
                        {workerPoolServicePreflight.checks
                          .filter((check) => check.status !== "ok")
                          .slice(0, 5)
                          .map((check) => (
                            <li key={check.check_id}>
                              <strong>{check.check_id}</strong> <Badge tone={check.status === "blocked" ? "danger" : "warn"}>{check.status}</Badge>
                              <br />
                              <span className="muted">{compact(check.summary, 180)}</span>
                              {check.remediation ? (
                                <>
                                  <br />
                                  <span className="muted">Fix: {compact(check.remediation, 180)}</span>
                                </>
                              ) : null}
                            </li>
                          ))}
                        {!workerPoolServicePreflight.checks.some((check) => check.status !== "ok") ? (
                          <li>All checked service prerequisites are ready.</li>
                        ) : null}
                      </ul>
                    </div>
                  ) : null}
                </details>
              </div>
              <div className="callout">
                <div className="worker-report-head">
                  <strong>Context window</strong>
                  <div className="button-row">
                    <button
                      className="mini"
                      onClick={() => currentEngagementId && runAction(() => refreshEngagement(currentEngagementId), "Refresh runtime board failed")}
                    >
                      Refresh
                    </button>
                    <button className="mini" onClick={resetRuntimeTaskDraft}>
                      Reset draft
                    </button>
                    <button className="mini" disabled={!selectedRuntimeTask} onClick={() => selectedRuntimeTask && focusRuntimeTask(selectedRuntimeTask)}>
                      Load selected
                    </button>
                  </div>
                  <Badge tone={agentRuntime.context_window.overflow_state === "ok" ? "ok" : "warn"}>
                    {agentRuntime.context_window.retained_tokens}/{agentRuntime.context_window.max_context_tokens}
                  </Badge>
                </div>
                <p className="muted">
                  {agentRuntime.context_window.strategy} · raw {agentRuntime.context_window.estimated_input_tokens} · retained{" "}
                  {agentRuntime.context_window.retained_tokens} · compressed {agentRuntime.context_window.compressed_tokens}
                </p>
                <div className="two-column-list">
                  <div>
                    <h4>Pinned / hot / retrieved</h4>
                    <ul className="compact-list">
                      {agentRuntime.context_window.sections.slice(0, 6).map((section) => (
                        <li key={section.section_id}>
                          <strong>{section.title}</strong>{" "}
                          <Badge tone={section.priority === "pinned" ? "ok" : section.priority === "hot" ? "ready" : "neutral"}>
                            {section.priority}
                          </Badge>
                          <br />
                          <span className="muted">
                            {compact(section.reason, 150)} · {section.estimated_tokens} tokens
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h4>Deferred loaders</h4>
                    <ul className="compact-list">
                      {agentRuntime.context_window.deferred_resource_hints.slice(0, 4).map((hint) => (
                        <li key={hint}>{compact(hint, 150)}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>
              <details open>
                <summary>Materialize worker plan</summary>
                <div className="callout">
                  <p className="muted">
                    Convert the current derived worker graph into event-sourced runtime tasks. Re-running is idempotent: existing
                    task IDs are skipped instead of duplicated.
                  </p>
                  <div className="form-grid two-col">
                    <label>
                      Worker kind filter
                      <input
                        placeholder="blank = all, or web_surface,safe_validation"
                        value={runtimePlanForm.workerKinds}
                        onChange={(event) => setRuntimePlanForm({ ...runtimePlanForm, workerKinds: event.target.value })}
                      />
                    </label>
                    <label>
                      Max tasks
                      <input
                        type="number"
                        min="1"
                        max="64"
                        value={runtimePlanForm.maxTasks}
                        onChange={(event) => setRuntimePlanForm({ ...runtimePlanForm, maxTasks: event.target.value })}
                      />
                    </label>
                  </div>
                  <div className="checkbox-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimePlanForm.includeSupervisor}
                        onChange={(event) => setRuntimePlanForm({ ...runtimePlanForm, includeSupervisor: event.target.checked })}
                      />
                      Include Supervisor
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimePlanForm.includeCompleted}
                        onChange={(event) => setRuntimePlanForm({ ...runtimePlanForm, includeCompleted: event.target.checked })}
                      />
                      Include completed workers
                    </label>
                  </div>
                  <label>
                    Plan reason
                    <input
                      value={runtimePlanForm.reason}
                      onChange={(event) => setRuntimePlanForm({ ...runtimePlanForm, reason: event.target.value })}
                    />
                  </label>
                  <div className="button-row">
                    <button className="primary" onClick={() => runAction(materializeAgentRuntimePlan, "Materialize runtime plan failed")}>
                      Materialize plan
                    </button>
                  </div>
                </div>
              </details>
              <details open>
                <summary>Scheduler tick</summary>
                <div className="callout">
                  <p className="muted">
                    Run a bounded scheduler loop: optionally materialize the worker plan, then lease multiple matching tasks up
                    to global and role-specific concurrency limits.
                  </p>
                  <div className="form-grid three-col">
                    <label>
                      Agent roles
                      <input
                        placeholder="blank = any, or web_asset_intelligence,host_pentest"
                        value={runtimeSchedulerForm.agentRoles}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, agentRoles: event.target.value })}
                      />
                    </label>
                    <label>
                      Worker kinds
                      <input
                        placeholder="blank = any, or web_surface,safe_validation"
                        value={runtimeSchedulerForm.workerKinds}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, workerKinds: event.target.value })}
                      />
                    </label>
                    <label>
                      Max claims
                      <input
                        type="number"
                        min="1"
                        max="64"
                        value={runtimeSchedulerForm.maxClaims}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, maxClaims: event.target.value })}
                      />
                    </label>
                    <label>
                      Max active leases
                      <input
                        type="number"
                        min="1"
                        max="256"
                        value={runtimeSchedulerForm.maxActiveLeases}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, maxActiveLeases: event.target.value })}
                      />
                    </label>
                    <label>
                      Per-role limit JSON
                      <input
                        placeholder='{"web_asset_intelligence":2,"host_pentest":1}'
                        value={runtimeSchedulerForm.perRoleLimitJson}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, perRoleLimitJson: event.target.value })}
                      />
                    </label>
                    <label>
                      TTL seconds
                      <input
                        type="number"
                        min="30"
                        value={runtimeSchedulerForm.ttlSeconds}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, ttlSeconds: event.target.value })}
                      />
                    </label>
                    <label>
                      Target assets
                      <input
                        placeholder={selectedAssetIds.length ? selectedAssetIds.join(", ") : "blank = selected assets / any"}
                        value={runtimeSchedulerForm.targetAssetIds}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, targetAssetIds: event.target.value })}
                      />
                    </label>
                    <label>
                      Host run
                      <input
                        placeholder={selectedHostRunId || "optional host run filter"}
                        value={runtimeSchedulerForm.hostRunId}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, hostRunId: event.target.value })}
                      />
                    </label>
                    <label>
                      Holder prefix
                      <input
                        value={runtimeSchedulerForm.holderPrefix}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, holderPrefix: event.target.value })}
                      />
                    </label>
                    <label>
                      Worker ID prefix
                      <input
                        value={runtimeSchedulerForm.workerIdPrefix}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, workerIdPrefix: event.target.value })}
                      />
                    </label>
                    <label>
                      Tick reason
                      <input
                        value={runtimeSchedulerForm.reason}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, reason: event.target.value })}
                      />
                    </label>
                  </div>
                  <div className="checkbox-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeSchedulerForm.ensurePlanMaterialized}
                        onChange={(event) =>
                          setRuntimeSchedulerForm({ ...runtimeSchedulerForm, ensurePlanMaterialized: event.target.checked })
                        }
                      />
                      Ensure plan materialized
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeSchedulerForm.includeSupervisor}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, includeSupervisor: event.target.checked })}
                      />
                      Include Supervisor
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeSchedulerForm.includeCompleted}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, includeCompleted: event.target.checked })}
                      />
                      Include completed workers
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeSchedulerForm.includePlanned}
                        onChange={(event) => setRuntimeSchedulerForm({ ...runtimeSchedulerForm, includePlanned: event.target.checked })}
                      />
                      Include planned tasks
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeSchedulerForm.includeWaitingUser}
                        onChange={(event) =>
                          setRuntimeSchedulerForm({ ...runtimeSchedulerForm, includeWaitingUser: event.target.checked })
                        }
                      />
                      Include waiting-user tasks
                    </label>
                  </div>
                  <div className="button-row">
                    <button className="primary" onClick={() => runAction(tickAgentRuntimeScheduler, "Scheduler tick failed")}>
                      Run scheduler tick
                    </button>
                  </div>
                </div>
              </details>
              <details open>
                <summary>Dispatch safe workers</summary>
                <div className="callout">
                  <p className="muted">
                    Claim and execute a bounded batch of safe non-Host workers through the same scheduler, worker-report
                    and Agent Action queue. Host Pentest execution remains a separate explicit Start action.
                  </p>
                  <div className="form-grid three-col">
                    <label>
                      Agent roles
                      <input
                        placeholder="blank = safe default roles"
                        value={runtimeDispatchForm.agentRoles}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, agentRoles: event.target.value })}
                      />
                    </label>
                    <label>
                      Worker kinds
                      <input
                        placeholder="blank = passive,web,knowledge,skill,evidence"
                        value={runtimeDispatchForm.workerKinds}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, workerKinds: event.target.value })}
                      />
                    </label>
                    <label>
                      Max tasks
                      <input
                        type="number"
                        min="1"
                        max="16"
                        value={runtimeDispatchForm.maxTasks}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, maxTasks: event.target.value })}
                      />
                    </label>
                    <label>
                      Loop max rounds
                      <input
                        type="number"
                        min="1"
                        max="12"
                        value={runtimeDispatchForm.loopMaxRounds}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, loopMaxRounds: event.target.value })}
                      />
                    </label>
                    <label>
                      Max active leases
                      <input
                        type="number"
                        min="1"
                        max="64"
                        value={runtimeDispatchForm.maxActiveLeases}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, maxActiveLeases: event.target.value })}
                      />
                    </label>
                    <label>
                      Per-role limit JSON
                      <input
                        placeholder='{"web_asset_intelligence":2}'
                        value={runtimeDispatchForm.perRoleLimitJson}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, perRoleLimitJson: event.target.value })}
                      />
                    </label>
                    <label>
                      TTL seconds
                      <input
                        type="number"
                        min="30"
                        value={runtimeDispatchForm.ttlSeconds}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, ttlSeconds: event.target.value })}
                      />
                    </label>
                    <label>
                      Target assets
                      <input
                        placeholder={selectedAssetIds.length ? selectedAssetIds.join(", ") : "blank = selected assets / any"}
                        value={runtimeDispatchForm.targetAssetIds}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, targetAssetIds: event.target.value })}
                      />
                    </label>
                    <label>
                      Host run
                      <input
                        placeholder={selectedHostRunId || "optional host run filter"}
                        value={runtimeDispatchForm.hostRunId}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, hostRunId: event.target.value })}
                      />
                    </label>
                    <label>
                      Dispatch reason
                      <input
                        value={runtimeDispatchForm.reason}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, reason: event.target.value })}
                      />
                    </label>
                  </div>
                  <div className="checkbox-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.ensurePlanMaterialized}
                        onChange={(event) =>
                          setRuntimeDispatchForm({ ...runtimeDispatchForm, ensurePlanMaterialized: event.target.checked })
                        }
                      />
                      Ensure plan materialized
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.includePlanned}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, includePlanned: event.target.checked })}
                      />
                      Include planned
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.includeWaitingUser}
                        onChange={(event) =>
                          setRuntimeDispatchForm({ ...runtimeDispatchForm, includeWaitingUser: event.target.checked })
                        }
                      />
                      Include waiting-user
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.includeCompleted}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, includeCompleted: event.target.checked })}
                      />
                      Include completed
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.dryRun}
                        onChange={(event) => setRuntimeDispatchForm({ ...runtimeDispatchForm, dryRun: event.target.checked })}
                      />
                      Dry-run tools
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.ingestPassiveCandidates}
                        onChange={(event) =>
                          setRuntimeDispatchForm({ ...runtimeDispatchForm, ingestPassiveCandidates: event.target.checked })
                        }
                      />
                      Ingest passive candidates
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.loopStopOnNoClaims}
                        onChange={(event) =>
                          setRuntimeDispatchForm({ ...runtimeDispatchForm, loopStopOnNoClaims: event.target.checked })
                        }
                      />
                      Loop stops when idle
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.loopStopOnBlocker}
                        onChange={(event) =>
                          setRuntimeDispatchForm({ ...runtimeDispatchForm, loopStopOnBlocker: event.target.checked })
                        }
                      />
                      Loop stops on blocker
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.loopStopOnWaitingUser}
                        onChange={(event) =>
                          setRuntimeDispatchForm({ ...runtimeDispatchForm, loopStopOnWaitingUser: event.target.checked })
                        }
                      />
                      Loop stops for user
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeDispatchForm.loopStopOnDeferred}
                        onChange={(event) =>
                          setRuntimeDispatchForm({ ...runtimeDispatchForm, loopStopOnDeferred: event.target.checked })
                        }
                      />
                      Loop stops on deferred
                    </label>
                  </div>
                  <div className="button-row">
                    <button className="primary" onClick={() => runAction(dispatchAgentRuntimeTasks, "Runtime dispatch failed")}>
                      Dispatch safe workers
                    </button>
                    <button onClick={() => runAction(dispatchAgentRuntimeLoop, "Runtime safe loop failed")}>
                      Run safe loop
                    </button>
                  </div>
                  {lastRuntimeDispatch ? (
                    <div className="compact-list">
                      <div className="summary-strip">
                        <Badge tone={lastRuntimeDispatch.executed_task_ids.length ? "ok" : "warn"}>
                          {lastRuntimeDispatch.executed_task_ids.length} executed
                        </Badge>
                        <span>{lastRuntimeDispatch.claimed_task_ids.length} claimed</span>
                        <span>{lastRuntimeDispatch.skipped_task_ids.length} skipped</span>
                        <span>{lastRuntimeDispatch.metrics.dry_run ? "dry-run" : "active safe"}</span>
                      </div>
                      <RuntimeDecisionCard decision={lastRuntimeDispatch.decision} />
                      <ul className="compact-list">
                        {lastRuntimeDispatch.task_results.slice(0, 4).map((result) => {
                          const service = objectValue(result.metadata.production_service_handler);
                          const feedback = objectValue(result.metadata.observation_feedback);
                          return (
                            <li key={`${lastRuntimeDispatch.dispatch_id}-${result.task_id}`}>
                              <strong>{result.worker_kind}</strong> <Badge tone={runtimeTaskTone(result.status)}>{result.status}</Badge>
                              {service ? (
                                <>
                                  {" "}
                                  <Badge tone={runtimeTaskTone(String(service.status || result.status))}>handler</Badge>
                                  {service.reflection_required ? <Badge tone="warn">reflection</Badge> : null}
                                  {service.judge_required ? <Badge tone="ok">judge</Badge> : null}
                                </>
                              ) : null}
                              <br />
                              <span className="muted">{compact(result.summary, 160)}</span>
                              {feedback?.next_action ? (
                                <p className="muted">feedback: {compact(feedback.next_action, 150)}</p>
                              ) : null}
                              {result.blockers.length ? <p className="warning-box">{result.blockers.slice(0, 2).join(" / ")}</p> : null}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ) : null}
                  {lastRuntimeDispatchLoop ? (
                    <div className="compact-list">
                      <div className="summary-strip">
                        <Badge tone={lastRuntimeDispatchLoop.stop_reason === "worker_blocker" ? "warn" : "ok"}>
                          {lastRuntimeDispatchLoop.stop_reason}
                        </Badge>
                        <span>{lastRuntimeDispatchLoop.dispatches.length} round(s)</span>
                        <span>{String(lastRuntimeDispatchLoop.metrics.executed_task_count || 0)} executed</span>
                        <span>{lastRuntimeDispatchLoop.metrics.dry_run ? "dry-run" : "active safe"}</span>
                      </div>
                      <RuntimeDecisionCard decision={lastRuntimeDispatchLoop.decision} compactMode />
                      <ul className="compact-list">
                        {lastRuntimeDispatchLoop.dispatches.slice(-4).map((dispatch) => (
                          <li key={dispatch.dispatch_id}>
                            <strong>{compact(dispatch.dispatch_id, 24)}</strong>{" "}
                            <span className="muted">
                              {dispatch.executed_task_ids.length}/{dispatch.claimed_task_ids.length} executed ·{" "}
                              {dispatch.task_results.map((result) => `${result.worker_kind}:${result.status}`).join(", ") || "no task"}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                  <h4>Dispatch job history</h4>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>Job</th>
                          <th>Type</th>
                          <th>Progress</th>
                          <th>Stop / time</th>
                        </tr>
                      </thead>
                      <tbody>
                        {runtimeDispatchJobs.length ? (
                          runtimeDispatchJobs.slice(0, 6).map((job) => (
                            <tr key={job.job_id}>
                              <td>
                                <strong>{compact(job.job_id, 24)}</strong>
                                <div className="muted">{job.actor}</div>
                              </td>
                              <td>
                                <Badge tone={job.job_type === "dispatch_loop" ? "ok" : "neutral"}>{job.job_type}</Badge>
                                {job.dry_run ? <Badge tone="warn">dry-run</Badge> : <Badge tone="ok">active safe</Badge>}
                                <Badge tone={runtimeDecisionTone(job.decision.severity)}>{job.decision.severity}</Badge>
                              </td>
                              <td>
                                {job.executed_task_count}/{job.claimed_task_count} executed
                                <div className="muted">
                                  {job.round_count ? `${job.round_count} round(s)` : `${job.task_result_count} result(s)`}
                                  {job.skipped_task_count ? ` · ${job.skipped_task_count} skipped` : ""}
                                </div>
                              </td>
                              <td>
                                {job.stop_reason || job.status}
                                {job.decision.next_action ? <div className="muted">{compact(job.decision.next_action, 96)}</div> : null}
                                <div className="muted">{new Date(job.updated_at).toLocaleString()}</div>
                              </td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={4}>No dispatch jobs yet.</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </details>
              <details open>
                <summary>Claim next task</summary>
                <div className="callout">
                  <p className="muted">
                    Simulate a worker pool claim: choose an Agent role / worker kind and lease the highest-priority matching
                    ready task. This is the bridge from Web task planning to real multi-worker execution.
                  </p>
                  <div className="form-grid three-col">
                    <label>
                      Agent role
                      <select
                        value={runtimeClaimForm.agentRole}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, agentRole: event.target.value })}
                      >
                        <option value="auto">Any role</option>
                        {MODEL_AGENT_ROLES.map((role) => (
                          <option key={role} value={role}>
                            {ROLE_LABELS[role]}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Worker kind
                      <select
                        value={runtimeClaimForm.workerKind}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, workerKind: event.target.value })}
                      >
                        <option value="">Any worker</option>
                        {RUNTIME_WORKER_KINDS.map((kind) => (
                          <option key={kind} value={kind}>
                            {kind}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Holder
                      <input
                        value={runtimeClaimForm.holderId}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, holderId: event.target.value })}
                      />
                    </label>
                    <label>
                      Worker ID
                      <input
                        placeholder="blank = worker kind"
                        value={runtimeClaimForm.workerId}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, workerId: event.target.value })}
                      />
                    </label>
                    <label>
                      TTL seconds
                      <input
                        type="number"
                        min="30"
                        value={runtimeClaimForm.ttlSeconds}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, ttlSeconds: event.target.value })}
                      />
                    </label>
                    <label>
                      Host run
                      <input
                        placeholder={selectedHostRunId || "optional host run filter"}
                        value={runtimeClaimForm.hostRunId}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, hostRunId: event.target.value })}
                      />
                    </label>
                    <label>
                      Target assets
                      <input
                        placeholder={selectedAssetIds.length ? selectedAssetIds.join(", ") : "blank = selected assets / any"}
                        value={runtimeClaimForm.targetAssetIds}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, targetAssetIds: event.target.value })}
                      />
                    </label>
                    <label>
                      Claim note
                      <input
                        value={runtimeClaimForm.note}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, note: event.target.value })}
                      />
                    </label>
                  </div>
                  <div className="checkbox-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeClaimForm.includePlanned}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, includePlanned: event.target.checked })}
                      />
                      Include planned tasks
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={runtimeClaimForm.includeWaitingUser}
                        onChange={(event) => setRuntimeClaimForm({ ...runtimeClaimForm, includeWaitingUser: event.target.checked })}
                      />
                      Include waiting-user tasks
                    </label>
                  </div>
                  <div className="button-row">
                    <button className="primary" onClick={() => runAction(claimNextAgentRuntimeTask, "Claim runtime task failed")}>
                      Claim next task
                    </button>
                  </div>
                </div>
              </details>
              <details open>
                <summary>Task draft</summary>
                <div className="callout">
                  <div className="summary-strip">
                    <span>create draft</span>
                    <span>{runtimeTaskDraft.agentRole}</span>
                    <span>{runtimeTaskDraft.workerKind || "auto worker"}</span>
                    <span>priority {runtimeTaskDraft.priority}</span>
                  </div>
                  <div className="form-grid two-col">
                    <label>
                      Agent role
                      <select
                        value={runtimeTaskDraft.agentRole}
                        onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, agentRole: event.target.value })}
                      >
                        {MODEL_AGENT_ROLES.map((role) => (
                          <option key={role} value={role}>
                            {ROLE_LABELS[role]}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Priority
                      <input
                        type="number"
                        min="0"
                        max="100"
                        value={runtimeTaskDraft.priority}
                        onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, priority: event.target.value })}
                      />
                    </label>
                    <label>
                      Title
                      <input
                        value={runtimeTaskDraft.title}
                        onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, title: event.target.value })}
                      />
                    </label>
                    <label>
                      Worker kind
                      <select
                        value={runtimeTaskDraft.workerKind}
                        onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, workerKind: event.target.value })}
                      >
                        <option value="">Auto / phase derived</option>
                        {RUNTIME_WORKER_KINDS.filter((kind) => kind !== "supervisor").map((kind) => (
                          <option key={kind} value={kind}>
                            {kind}
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <label>
                    Objective
                    <textarea
                      value={runtimeTaskDraft.objective}
                      onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, objective: event.target.value })}
                    />
                  </label>
                  <details>
                    <summary>Advanced draft fields</summary>
                    <div className="form-grid two-col">
                      <label>
                        Parent task ID
                        <input
                          placeholder={selectedRuntimeTask ? selectedRuntimeTask.task_id : "optional parent task id"}
                          value={runtimeTaskDraft.parentTaskId}
                          onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, parentTaskId: event.target.value })}
                        />
                      </label>
                      <label>
                        Depends on task IDs
                        <input
                          placeholder="comma or newline separated"
                          value={runtimeTaskDraft.dependsOnTaskIds}
                          onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, dependsOnTaskIds: event.target.value })}
                        />
                      </label>
                      <label>
                        Target asset IDs
                        <input
                          placeholder={selectedAssetIds.length ? selectedAssetIds.join(", ") : "asset ids or leave blank"}
                          value={runtimeTaskDraft.targetAssetIds}
                          onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, targetAssetIds: event.target.value })}
                        />
                      </label>
                      <label>
                        Host run ID
                        <input
                          placeholder={selectedHostRunId || "optional host run id"}
                          value={runtimeTaskDraft.hostRunId}
                          onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, hostRunId: event.target.value })}
                        />
                      </label>
                      <label>
                        Context fingerprint
                        <input
                          placeholder="optional context fingerprint"
                          value={runtimeTaskDraft.contextFingerprint}
                          onChange={(event) => setRuntimeTaskDraft({ ...runtimeTaskDraft, contextFingerprint: event.target.value })}
                        />
                      </label>
                    </div>
                  </details>
                  <div className="button-row">
                    <button className="primary" onClick={() => runAction(createAgentRuntimeTask, "Create runtime task failed")}>
                      Create task
                    </button>
                    <button onClick={resetRuntimeTaskDraft}>Reset draft</button>
                  </div>
                  <p className="muted">{runtimeNotice}</p>
                </div>
              </details>
              <details open>
                <summary>Selected task</summary>
                {selectedRuntimeTask ? (
                  <div className="callout">
                    <div className="summary-strip">
                      <Badge tone={runtimeTaskTone(selectedRuntimeTask.status)}>{selectedRuntimeTask.status}</Badge>
                      <span>{selectedRuntimeTask.agent_role}</span>
                      <span>{selectedRuntimeTask.worker_kind}</span>
                      <span>priority {selectedRuntimeTask.priority}</span>
                      <span>attempt {selectedRuntimeTask.attempt}</span>
                      <span>phase {selectedRuntimeTask.phase}</span>
                      <span>session {compact(selectedRuntimeTask.session_id, 18)}</span>
                      {selectedRuntimeTask.lease ? <Badge tone={selectedRuntimeTask.lease.status === "active" ? "ok" : "warn"}>lease {selectedRuntimeTask.lease.status}</Badge> : null}
                    </div>
                    <p className="muted">{runtimeTaskSummary(selectedRuntimeTask) || "No task summary yet."}</p>
                    {selectedRuntimeTaskHostProgress ? (
                      <div className="callout">
                        <div className="summary-strip">
                          <Badge tone={runtimeTaskTone(selectedRuntimeTaskHostProgress.status)}>
                            {selectedRuntimeTaskHostProgress.status || "progress"}
                          </Badge>
                          <Badge tone="neutral">{selectedRuntimeTaskHostProgress.host_stage_node}</Badge>
                          {selectedRuntimeTaskHostProgress.failure_category ? (
                            <Badge tone={selectedRuntimeTaskHostProgress.failure_category === "evidence_gap" ? "warn" : "neutral"}>
                              {selectedRuntimeTaskHostProgress.failure_category}
                            </Badge>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.repair_actions.length ? (
                            <Badge tone="warn">{selectedRuntimeTaskHostProgress.repair_actions.length} repair(s)</Badge>
                          ) : null}
                        </div>
                        {selectedRuntimeTaskHostProgress.summary ? (
                          <p className="muted">{compact(selectedRuntimeTaskHostProgress.summary, 240)}</p>
                        ) : null}
                        {selectedRuntimeTaskHostProgress.next_action ? (
                          <p className="muted">
                            <strong>Next:</strong> {compact(selectedRuntimeTaskHostProgress.next_action, 220)}
                          </p>
                        ) : null}
                        <div className="summary-strip">
                          {selectedRuntimeTaskHostProgress.service_finding_refs.length ? (
                            <span>{selectedRuntimeTaskHostProgress.service_finding_refs.length} service ref(s)</span>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.hypothesis_refs.length ? (
                            <span>{selectedRuntimeTaskHostProgress.hypothesis_refs.length} hypothesis ref(s)</span>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.work_order_refs.length ? (
                            <span>{selectedRuntimeTaskHostProgress.work_order_refs.length} work order(s)</span>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.l3_candidate_refs.length ? (
                            <span>{selectedRuntimeTaskHostProgress.l3_candidate_refs.length} candidate(s)</span>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.poc_strategy_refs.length ? (
                            <span>{selectedRuntimeTaskHostProgress.poc_strategy_refs.length} strategy(s)</span>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.evidence_ref_ids.length ? (
                            <span>{selectedRuntimeTaskHostProgress.evidence_ref_ids.length} evidence ref(s)</span>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.checkpoint_refs.length ? (
                            <span>{selectedRuntimeTaskHostProgress.checkpoint_refs.length} checkpoint(s)</span>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.resume_plan_refs.length ? (
                            <span>{selectedRuntimeTaskHostProgress.resume_plan_refs.length} resume plan(s)</span>
                          ) : null}
                          {selectedRuntimeTaskHostProgress.failure_attribution_refs.length ? (
                            <span>{selectedRuntimeTaskHostProgress.failure_attribution_refs.length} failure ref(s)</span>
                          ) : null}
                        </div>
                        {selectedRuntimeTaskHostProgress.tool_result_envelope_refs.length ? (
                          <p className="muted">
                            Envelopes:{" "}
                            {selectedRuntimeTaskHostProgress.tool_result_envelope_refs
                              .slice(0, 4)
                              .map((ref) => compact(ref, 26))
                              .join(", ")}
                          </p>
                        ) : null}
                        {selectedRuntimeTaskHostProgress.claim_boundary ? (
                          <p className="muted">{compact(selectedRuntimeTaskHostProgress.claim_boundary, 240)}</p>
                        ) : null}
                      </div>
                    ) : null}
                    <div className="two-column-list">
                      <div>
                        <h4>Task graph</h4>
                        <ul className="compact-list">
                          <li>
                            <strong>Parent</strong> {selectedRuntimeTask.parent_task_id || "-"}
                          </li>
                          <li>
                            <strong>Depends on</strong> {selectedRuntimeTask.depends_on_task_ids.join(", ") || "-"}
                          </li>
                          <li>
                            <strong>Children</strong> {selectedRuntimeTask.child_task_ids.join(", ") || "-"}
                          </li>
                          <li>
                            <strong>Target assets</strong> {selectedRuntimeTask.target_asset_ids.join(", ") || "-"}
                          </li>
                          <li>
                            <strong>Host run</strong> {selectedRuntimeTask.host_run_id || "-"}
                          </li>
                          <li>
                            <strong>Context</strong> {compact(selectedRuntimeTask.context_fingerprint || "-", 24)}
                          </li>
                          <li>
                            <strong>Branch</strong>{" "}
                            {selectedRuntimeTask.branch_id
                              ? `${compact(selectedRuntimeTask.branch_id, 24)} from ${compact(selectedRuntimeTask.source_task_id || "-", 24)}`
                              : "-"}
                          </li>
                          <li>
                            <strong>Lease</strong>{" "}
                            {selectedRuntimeTask.lease
                              ? `${selectedRuntimeTask.lease.status} / ${compact(selectedRuntimeTask.lease.holder_id, 18)} / expires ${new Date(selectedRuntimeTask.lease.expires_at).toLocaleString()}`
                              : "-"}
                          </li>
                          {selectedRuntimeTaskMetadata?.last_summary ? (
                            <li>
                              <strong>Last summary</strong> {compact(selectedRuntimeTaskMetadata.last_summary, 140)}
                            </li>
                          ) : null}
                        </ul>
                      </div>
                      <div>
                        <h4>Task update</h4>
                        <div className="form-grid one-col compact-form">
                          <label>
                            Status
                            <select
                              value={runtimeTaskUpdate.status}
                              onChange={(event) => setRuntimeTaskUpdate({ ...runtimeTaskUpdate, status: event.target.value })}
                            >
                              {RUNTIME_TASK_STATUSES.map((status) => (
                                <option key={status} value={status}>
                                  {status}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label>
                            Context fingerprint
                            <input
                              value={runtimeTaskUpdate.contextFingerprint}
                              onChange={(event) => setRuntimeTaskUpdate({ ...runtimeTaskUpdate, contextFingerprint: event.target.value })}
                            />
                          </label>
                          <label>
                            Summary
                            <textarea
                              rows={3}
                              value={runtimeTaskUpdate.summary}
                              onChange={(event) => setRuntimeTaskUpdate({ ...runtimeTaskUpdate, summary: event.target.value })}
                            />
                          </label>
                          <label>
                            Next action
                            <input
                              value={runtimeTaskUpdate.nextAction}
                              onChange={(event) => setRuntimeTaskUpdate({ ...runtimeTaskUpdate, nextAction: event.target.value })}
                            />
                          </label>
                          <label>
                            Blockers
                            <input
                              placeholder="comma or newline separated"
                              value={runtimeTaskUpdate.blockers}
                              onChange={(event) => setRuntimeTaskUpdate({ ...runtimeTaskUpdate, blockers: event.target.value })}
                            />
                          </label>
                          <label>
                            Evidence refs
                            <input
                              placeholder="comma or newline separated"
                              value={runtimeTaskUpdate.evidenceRefs}
                              onChange={(event) => setRuntimeTaskUpdate({ ...runtimeTaskUpdate, evidenceRefs: event.target.value })}
                            />
                          </label>
                        </div>
                        <div className="button-row">
                          <button className="primary" onClick={() => runAction(() => updateAgentRuntimeTask(), "Update runtime task failed")}>
                            Save update
                          </button>
                          <button onClick={() => runAction(() => updateSelectedRuntimeTaskStatus("ready"), "Mark ready failed")}>
                            Ready
                          </button>
                          <button onClick={() => runAction(() => updateSelectedRuntimeTaskStatus("running"), "Mark running failed")}>
                            Running
                          </button>
                          <button onClick={() => runAction(() => updateSelectedRuntimeTaskStatus("waiting_user"), "Mark waiting failed")}>
                            Waiting user
                          </button>
                          <button onClick={() => runAction(() => updateSelectedRuntimeTaskStatus("blocked"), "Mark blocked failed")}>
                            Blocked
                          </button>
                          <button onClick={() => runAction(() => updateSelectedRuntimeTaskStatus("completed"), "Mark completed failed")}>
                            Complete
                          </button>
                          <button onClick={() => runAction(() => updateSelectedRuntimeTaskStatus("failed"), "Mark failed failed")}>
                            Failed
                          </button>
                          <button onClick={() => focusRuntimeTask(selectedRuntimeTask)}>Load into editor</button>
                          <button
                            onClick={() =>
                              runAction(
                                () => loadRuntimeTaskExecutionEnvelope(selectedRuntimeTask.task_id),
                                "Load Agent execution envelope failed",
                              )
                            }
                          >
                            Load Agent envelope
                          </button>
                          <button onClick={() => setSelectedRuntimeTaskId("")}>Clear selection</button>
                        </div>
                        <p className="muted">{runtimeNotice}</p>
                        {lastRuntimeTaskExecutionEnvelope?.task_id === selectedRuntimeTask.task_id ? (
                          <details open>
                            <summary>Agent execution envelope</summary>
                            <div className="worker-report">
                              {(() => {
                                const envelope = lastRuntimeTaskExecutionEnvelope.execution_envelope;
                                const patterns = stringArrayValue(envelope.reasoning_patterns, 6);
                                const toolIntents = objectArrayValue(envelope.tool_intents, 8);
                                const resourceReads = objectArrayValue(envelope.resource_read_plan, 6);
                                const criteria = stringArrayValue(envelope.success_criteria, 4);
                                const requirements = stringArrayValue(envelope.evidence_requirements, 4);
                                return (
                                  <>
                                    <div className="worker-report-head">
                                      <strong>{String(envelope.node_title || envelope.node_id || "Agent task")}</strong>
                                      <div className="summary-strip">
                                        <Badge tone="neutral">{String(envelope.agent_role || selectedRuntimeTask.agent_role)}</Badge>
                                        <Badge tone="ready">{String(envelope.node_id || selectedRuntimeTask.worker_kind)}</Badge>
                                      </div>
                                    </div>
                                    <p className="muted">
                                      {patterns.join(" + ") || "planned"} · tools {toolIntents.length} · resources {resourceReads.length} · ctx{" "}
                                      {compact(lastRuntimeTaskExecutionEnvelope.context_fingerprint, 18)}
                                    </p>
                                    {toolIntents.length ? (
                                      <p className="muted">
                                        Tool intents:{" "}
                                        {toolIntents
                                          .map((tool) => `${String(tool.tool_id || "-")}${Boolean(tool.requires_human_gate) ? "(gate)" : ""}`)
                                          .join(", ")}
                                      </p>
                                    ) : null}
                                    {resourceReads.length ? (
                                      <p className="muted">
                                        Resource reads:{" "}
                                        {resourceReads
                                          .map((read) => `${String(read.mode || "head")}:${compact(String(read.uri || ""), 46)}`)
                                          .join(", ")}
                                      </p>
                                    ) : null}
                                    <ul className="compact-list">
                                      {criteria.map((item) => (
                                        <li key={`criteria-${item}`}>{compact(item, 160)}</li>
                                      ))}
                                      {requirements.map((item) => (
                                        <li key={`req-${item}`}>
                                          <Badge tone="neutral">evidence</Badge> {compact(item, 160)}
                                        </li>
                                      ))}
                                    </ul>
                                    {lastRuntimeTaskExecutionEnvelope.warnings.length ? (
                                      <p className="muted">Warnings: {lastRuntimeTaskExecutionEnvelope.warnings.slice(0, 3).join(" / ")}</p>
                                    ) : null}
                                  </>
                                );
                              })()}
                            </div>
                          </details>
                        ) : null}
                        {lastRuntimeTaskToolLoop?.task_id === selectedRuntimeTask.task_id ? (
                          <details open>
                            <summary>LLM tool-loop turns</summary>
                            <div className="summary-strip">
                              <span>{String(lastRuntimeTaskToolLoop.metrics.turn_count || 0)} turn(s)</span>
                              <span>{String(lastRuntimeTaskToolLoop.metrics.tool_call_count || 0)} tool call(s)</span>
                              <span>{String(lastRuntimeTaskToolLoop.metrics.tool_result_envelope_count || 0)} envelope(s)</span>
                              <span>{String(lastRuntimeTaskToolLoop.metrics.latest_status || "none")}</span>
                            </div>
                            <ul className="compact-list">
                              {lastRuntimeTaskToolLoop.turns.slice(-8).map((turn) => {
                                const turnProgress = hostStageProgressSummary(turn.metadata);
                                return (
                                <li key={turn.turn_id}>
                                  <div className="summary-strip">
                                    <strong>Turn {turn.turn_index}</strong>
                                    <Badge tone={runtimeTaskTone(turn.status)}>{turn.status}</Badge>
                                    {turn.reflection_required ? <Badge tone="warn">reflection</Badge> : null}
                                    {turn.judge_required ? <Badge tone="neutral">judge</Badge> : null}
                                    {turnProgress ? <Badge tone="neutral">{turnProgress.host_stage_node}</Badge> : null}
                                  </div>
                                  <p className="muted">{compact(turn.summary || turn.thought_summary || turn.chosen_action, 220)}</p>
                                  {turnProgress && (turnProgress.failure_category || turnProgress.repair_actions.length) ? (
                                    <p className="muted">
                                      {turnProgress.failure_category ? `Failure: ${turnProgress.failure_category}` : "Repair required"}
                                      {turnProgress.repair_actions.length ? ` · repairs ${turnProgress.repair_actions.slice(0, 3).join(", ")}` : ""}
                                    </p>
                                  ) : null}
                                  {turnProgress &&
                                  (turnProgress.checkpoint_refs.length ||
                                    turnProgress.resume_plan_refs.length ||
                                    turnProgress.failure_attribution_refs.length) ? (
                                    <p className="muted">
                                      Checkpoints {turnProgress.checkpoint_refs.length} · resume plans{" "}
                                      {turnProgress.resume_plan_refs.length} · failure refs{" "}
                                      {turnProgress.failure_attribution_refs.length}
                                    </p>
                                  ) : null}
                                  {turn.tool_calls.length ? (
                                    <p className="muted">
                                      Tools:{" "}
                                      {turn.tool_calls
                                        .slice(0, 6)
                                        .map((call) => `${String(call.tool_id || call.call_id || "tool")}:${String(call.status || "")}`)
                                        .join(", ")}
                                    </p>
                                  ) : null}
                                  {turn.tool_result_envelope_refs.length || turn.repair_actions.length ? (
                                    <p className="muted">
                                      Envelopes {turn.tool_result_envelope_refs.slice(0, 4).map((ref) => compact(ref, 28)).join(", ") || "none"}
                                      {turn.repair_actions.length ? ` · repairs ${turn.repair_actions.slice(0, 3).join(", ")}` : ""}
                                    </p>
                                  ) : null}
                                  {turnProgress?.claim_boundary ? (
                                    <p className="muted">{compact(turnProgress.claim_boundary, 180)}</p>
                                  ) : null}
                                </li>
                                );
                              })}
                              {!lastRuntimeTaskToolLoop.turns.length ? <Empty>No tool-loop turns recorded for this task yet.</Empty> : null}
                            </ul>
                          </details>
                        ) : null}
                      </div>
                    </div>
                    <details open>
                      <summary>Worker report</summary>
                      <div className="callout">
                        <p className="muted">
                          Report a worker result for the selected task. This updates task status, binds evidence/artifact refs,
                          records metrics, and can release the active lease in one audited operation.
                        </p>
                        <div className="form-grid two-col compact-form">
                          <label>
                            Report status
                            <select
                              value={runtimeWorkerReportForm.status}
                              onChange={(event) =>
                                setRuntimeWorkerReportForm({ ...runtimeWorkerReportForm, status: event.target.value })
                              }
                            >
                              {RUNTIME_TASK_STATUSES.filter((status) => status !== "planned").map((status) => (
                                <option key={status} value={status}>
                                  {status}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label>
                            Metrics JSON
                            <input
                              placeholder='{"commands":2,"success":true}'
                              value={runtimeWorkerReportForm.metricsJson}
                              onChange={(event) =>
                                setRuntimeWorkerReportForm({ ...runtimeWorkerReportForm, metricsJson: event.target.value })
                              }
                            />
                          </label>
                          <label>
                            Summary
                            <textarea
                              rows={3}
                              value={runtimeWorkerReportForm.summary}
                              onChange={(event) =>
                                setRuntimeWorkerReportForm({ ...runtimeWorkerReportForm, summary: event.target.value })
                              }
                            />
                          </label>
                          <label>
                            Next action
                            <textarea
                              rows={3}
                              value={runtimeWorkerReportForm.nextAction}
                              onChange={(event) =>
                                setRuntimeWorkerReportForm({ ...runtimeWorkerReportForm, nextAction: event.target.value })
                              }
                            />
                          </label>
                          <label>
                            Blockers
                            <input
                              placeholder="comma or newline separated"
                              value={runtimeWorkerReportForm.blockers}
                              onChange={(event) =>
                                setRuntimeWorkerReportForm({ ...runtimeWorkerReportForm, blockers: event.target.value })
                              }
                            />
                          </label>
                          <label>
                            Evidence refs
                            <input
                              placeholder="evidence ids"
                              value={runtimeWorkerReportForm.evidenceRefs}
                              onChange={(event) =>
                                setRuntimeWorkerReportForm({ ...runtimeWorkerReportForm, evidenceRefs: event.target.value })
                              }
                            />
                          </label>
                          <label>
                            Artifact refs
                            <input
                              placeholder="artifact uri/hash refs"
                              value={runtimeWorkerReportForm.artifactRefs}
                              onChange={(event) =>
                                setRuntimeWorkerReportForm({ ...runtimeWorkerReportForm, artifactRefs: event.target.value })
                              }
                            />
                          </label>
                        </div>
                        <div className="checkbox-row">
                          <label>
                            <input
                              type="checkbox"
                              checked={runtimeWorkerReportForm.releaseLease}
                              onChange={(event) =>
                                setRuntimeWorkerReportForm({ ...runtimeWorkerReportForm, releaseLease: event.target.checked })
                              }
                            />
                            Release active lease
                          </label>
                        </div>
                        <div className="button-row">
                          <button
                            className="primary"
                            onClick={() => runAction(reportSelectedRuntimeWorkerResult, "Report worker result failed")}
                          >
                            Report worker result
                          </button>
                        </div>
                      </div>
                    </details>
                    <details open>
                      <summary>Scheduler lease / retry controls</summary>
                      <div className="form-grid two-col compact-form">
                        <label>
                          Holder
                          <input
                            value={runtimeLeaseForm.holderId}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, holderId: event.target.value })}
                          />
                        </label>
                        <label>
                          Worker id
                          <input
                            placeholder={selectedRuntimeTask.worker_kind}
                            value={runtimeLeaseForm.workerId}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, workerId: event.target.value })}
                          />
                        </label>
                        <label>
                          TTL seconds
                          <input
                            type="number"
                            min="30"
                            value={runtimeLeaseForm.ttlSeconds}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, ttlSeconds: event.target.value })}
                          />
                        </label>
                        <label>
                          Release status
                          <select
                            value={runtimeLeaseForm.releaseStatus}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, releaseStatus: event.target.value })}
                          >
                            {RUNTIME_TASK_STATUSES.map((status) => (
                              <option key={status} value={status}>
                                {status}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label>
                          Lease note
                          <input
                            value={runtimeLeaseForm.note}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, note: event.target.value })}
                          />
                        </label>
                        <label>
                          Heartbeat message
                          <input
                            value={runtimeLeaseForm.heartbeatMessage}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, heartbeatMessage: event.target.value })}
                          />
                        </label>
                        <label>
                          Release / branch reason
                          <input
                            value={runtimeLeaseForm.releaseReason}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, releaseReason: event.target.value })}
                          />
                        </label>
                        <label>
                          Reap reason
                          <input
                            value={runtimeLeaseForm.reapReason}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, reapReason: event.target.value })}
                          />
                        </label>
                        <label>
                          Branch mode
                          <select
                            value={runtimeLeaseForm.branchMode}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, branchMode: event.target.value })}
                          >
                            <option value="retry">retry</option>
                            <option value="resume">resume</option>
                            <option value="fork">fork</option>
                          </select>
                        </label>
                        <label>
                          Branch title
                          <input
                            placeholder={`Retry: ${selectedRuntimeTask.title}`}
                            value={runtimeLeaseForm.branchTitle}
                            onChange={(event) => setRuntimeLeaseForm({ ...runtimeLeaseForm, branchTitle: event.target.value })}
                          />
                        </label>
                      </div>
                      <div className="button-row">
                        <button className="primary" onClick={() => runAction(leaseSelectedRuntimeTask, "Lease runtime task failed")}>
                          Acquire lease
                        </button>
                        <button onClick={() => runAction(heartbeatSelectedRuntimeTask, "Heartbeat runtime task failed")}>
                          Heartbeat
                        </button>
                        <button onClick={() => runAction(releaseSelectedRuntimeTask, "Release runtime task failed")}>
                          Release
                        </button>
                        <button
                          onClick={() => runAction(cancelSelectedRuntimeTask, "Cancel runtime task failed")}
                          disabled={["completed", "cancelled"].includes(selectedRuntimeTask.status)}
                        >
                          Cancel task
                        </button>
                        <button onClick={() => runAction(reapExpiredRuntimeLeases, "Reap expired runtime leases failed")}>
                          Reap expired
                        </button>
                        <button onClick={() => runAction(branchSelectedRuntimeTask, "Create runtime branch failed")}>
                          Retry / resume / fork
                        </button>
                      </div>
                    </details>
                  </div>
                ) : (
                  <Empty>Select a task to inspect and update it.</Empty>
                )}
              </details>
              <div className="two-column-list">
                <div>
                  <h4>Active tasks</h4>
                  <ul className="compact-list">
                    {agentRuntime.tasks.slice(0, 6).map((task) => (
                      <li key={task.task_id}>
                        <div className="summary-strip">
                          <strong>{task.title}</strong>
                          <Badge tone={runtimeTaskTone(task.status)}>{task.status}</Badge>
                          {task.lease ? <Badge tone={task.lease.status === "active" ? "ok" : "warn"}>{task.lease.status}</Badge> : null}
                          {task.branch_id ? <Badge tone="neutral">branch</Badge> : null}
                          {task.task_id === selectedRuntimeTaskId && <Badge tone="ok">selected</Badge>}
                        </div>
                        <p className="muted">
                          {compact(task.objective, 130)} · {task.worker_kind} · attempt {task.attempt} · {compact(task.next_action, 120)}
                        </p>
                        <div className="button-row">
                          <button className="mini" onClick={() => setSelectedRuntimeTaskId(task.task_id)}>
                            Select
                          </button>
                          <button className="mini" onClick={() => setSelectedRuntimeSessionId(task.session_id)}>
                            Session
                          </button>
                          <button className="mini" onClick={() => focusRuntimeTask(task)}>
                            Edit
                          </button>
                        </div>
                      </li>
                    ))}
                    {!agentRuntime.tasks.length && <Empty>No runtime tasks yet.</Empty>}
                  </ul>
                </div>
                <div>
                  <h4>Worker plan</h4>
                  <ul className="compact-list">
                    {agentRuntime.workers.slice(0, 6).map((worker) => (
                      <li key={worker.worker_id}>
                        <strong>{worker.worker_kind}</strong> <Badge tone={runtimeTaskTone(worker.status)}>{worker.status}</Badge>
                        <br />
                        <span className="muted">
                          {worker.agent_role} · {worker.input_contract}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
              <details open>
                <summary>Agent sessions</summary>
                <div className="callout">
                  <div className="worker-report-head">
                    <strong>Session manager</strong>
                    {selectedRuntimeSession ? (
                      <Badge tone={selectedRuntimeSession.status}>{selectedRuntimeSession.status}</Badge>
                    ) : (
                      <Badge tone="neutral">no session selected</Badge>
                    )}
                  </div>
                  <p className="muted">
                    Sessions are long-running Agent conversations over runtime tasks. Pause/continue is cooperative and auditable;
                    fork creates a separate branch session with its own root task.
                  </p>
                  {runtimeSessionCockpit ? (
                    (() => {
                      const cockpit = runtimeSessionCockpit;
                      const focus = cockpit.focus_task.task;
                      const sessionMatches = cockpit.session.session_id === selectedRuntimeSessionId;
                      const operations = new Set(
                        cockpit.available_operations.filter((operation) => operation.enabled).map((operation) => operation.operation_id),
                      );
                      return (
                        <div className="callout">
                          <div className="worker-report-head">
                            <strong>Session Cockpit</strong>
                            <div className="summary-strip">
                              <Badge tone={runtimeTaskTone(focus.status)}>{focus.status}</Badge>
                              <Badge tone={cockpit.focus_task.recommended_view === "review" ? "warn" : "neutral"}>
                                {cockpit.focus_task.recommended_view}
                              </Badge>
                              {cockpit.focus_task.has_active_lease ? <Badge tone="ok">active lease</Badge> : null}
                              {cockpit.latest_tool_loop ? <Badge tone="ready">turn {cockpit.latest_tool_loop.turn_index}</Badge> : null}
                              <span>{cockpit.child_tasks.length} child task(s)</span>
                              <span>{cockpit.evidence_count} evidence ref(s)</span>
                              <span>{cockpit.actions.length} action(s)</span>
                            </div>
                          </div>
                          {!sessionMatches ? (
                            <p className="muted">Cockpit is refreshing for the newly selected session.</p>
                          ) : null}
                          <p className="muted">
                            <strong>{focus.title}</strong> 路 {focus.worker_kind} 路 {compact(focus.task_id, 24)}
                          </p>
                          <p className="muted">
                            <strong>Next:</strong> {compact(cockpit.next_action || focus.next_action || "Load the Agent envelope or tick the worker pool.", 260)}
                          </p>
                          <div className="summary-strip">
                            <Badge
                              tone={
                                cockpit.worker_pool.desired_state === "running"
                                  ? "ok"
                                  : cockpit.worker_pool.desired_state === "paused"
                                    ? "warn"
                                    : "neutral"
                              }
                            >
                              pool {cockpit.worker_pool.desired_state}
                            </Badge>
                            <span>{cockpit.worker_pool.active_lease_count} lease(s)</span>
                            <span>{cockpit.runners.filter((runner) => runner.online).length}/{cockpit.runners.length} runner(s) online</span>
                            <span>report {compact(cockpit.report_id || "current", 20)}</span>
                            <span>events {cockpit.event_count}</span>
                          </div>
                          <div className="callout subtle">
                            <div className="worker-report-head">
                              <strong>Context connectors</strong>
                              <div className="summary-strip">
                                <Badge tone={cockpit.context_connectors.operator_intake_plan_id ? "ok" : "neutral"}>
                                  intake {cockpit.context_connectors.operator_intake_plan_id ? "loaded" : "none"}
                                </Badge>
                                <Badge tone={cockpit.context_connectors.context_overflow_state === "ok" ? "ok" : "warn"}>
                                  ctx {cockpit.context_connectors.context_overflow_state || "unknown"}
                                </Badge>
                                <Badge tone={cockpit.context_connectors.context_cache_enabled ? "ok" : "neutral"}>
                                  cache {cockpit.context_connectors.context_cache_enabled ? "on" : "off"}
                                </Badge>
                              </div>
                            </div>
                            <p className="muted">
                              Route {compact(cockpit.context_connectors.model_route || cockpit.session.model_route || "default", 80)} ·
                              Knowledge {cockpit.context_connectors.knowledge_default || "default"} / search{" "}
                              {cockpit.context_connectors.online_search_default || "operator"} / skills{" "}
                              {cockpit.context_connectors.skill_loading_default || "recommend"}
                            </p>
                            {cockpit.context_connectors.operator_goal ? (
                              <p className="muted">Goal: {compact(cockpit.context_connectors.operator_goal, 220)}</p>
                            ) : null}
                            <div className="summary-strip">
                              <span>{cockpit.context_connectors.active_knowledge_source_count} active knowledge source(s)</span>
                              <span>{cockpit.context_connectors.approved_skill_count} approved skill(s)</span>
                              <span>{cockpit.context_connectors.retrieved_knowledge_ref_count} retrieved ref(s)</span>
                              <span>{cockpit.context_connectors.loaded_skill_ref_count} loaded skill ref(s)</span>
                            </div>
                            {cockpit.navigation_targets.length ? (
                              <div className="summary-strip">
                                {cockpit.navigation_targets.slice(0, 8).map((target) => (
                                  <button
                                    key={target.target_id}
                                    className="mini"
                                    disabled={!target.enabled}
                                    title={target.reason}
                                    onClick={() => setNotice(`${target.label}: ${target.reason}`)}
                                  >
                                    {target.label}
                                  </button>
                                ))}
                              </div>
                            ) : null}
                          </div>
                          {cockpit.latest_tool_loop ? (
                            <p className="muted">
                              Latest turn: {compact(cockpit.latest_tool_loop.summary || cockpit.latest_tool_loop.chosen_action, 220)}
                              {cockpit.latest_tool_loop.reflection_required ? " 路 reflection" : ""}
                              {cockpit.latest_tool_loop.judge_required ? " 路 judge" : ""}
                            </p>
                          ) : (
                            <p className="muted">No tool-loop turn yet. Load the envelope, then let a worker produce the first observation.</p>
                          )}
                          {cockpit.warnings.length ? (
                            <ul className="compact-list">
                              {cockpit.warnings.slice(0, 4).map((warning) => (
                                <li key={warning}>
                                  <Badge tone="warn">note</Badge> {compact(warning, 180)}
                                </li>
                              ))}
                            </ul>
                          ) : null}
                          {cockpit.actions.length ? (
                            <ul className="compact-list">
                              {cockpit.actions.slice(0, 3).map((action) => (
                                <li key={action.action_id}>
                                  <Badge tone={actionStatusTone(action.status)}>{action.status}</Badge>{" "}
                                  <strong>{compact(action.title, 80)}</strong>
                                  <br />
                                  <span className="muted">{compact(action.operator_action, 180)}</span>
                                </li>
                              ))}
                            </ul>
                          ) : null}
                          <div className="button-row">
                            <button
                              className="primary"
                              onClick={() => runAction(() => loadSelectedRuntimeSessionCockpit(), "Load session cockpit failed")}
                            >
                              Refresh cockpit
                            </button>
                            <button
                              onClick={() => {
                                setSelectedRuntimeTaskId(focus.task_id);
                                focusRuntimeTask(focus);
                              }}
                            >
                              Select focus
                            </button>
                            <button
                              disabled={!operations.has("load_agent_envelope")}
                              onClick={() => runAction(() => loadRuntimeTaskExecutionEnvelope(focus.task_id), "Load Agent execution envelope failed")}
                            >
                              Load envelope + loop
                            </button>
                            <button
                              disabled={!operations.has("pause_session")}
                              onClick={() => runAction(() => controlSelectedRuntimeSession("pause"), "Pause runtime session failed")}
                            >
                              Pause
                            </button>
                            <button
                              className={operations.has("continue_session") ? "primary" : ""}
                              disabled={!operations.has("continue_session")}
                              onClick={() => runAction(() => controlSelectedRuntimeSession("continue"), "Continue runtime session failed")}
                            >
                              Continue
                            </button>
                            <button
                              disabled={!operations.has("fork_session")}
                              onClick={() =>
                                runAction(() => controlSelectedRuntimeSession("fork", focus.task_id), "Fork runtime session failed")
                              }
                            >
                              Fork here
                            </button>
                            <button
                              disabled={!operations.has("tick_worker_pool")}
                              onClick={() => runAction(tickRuntimeWorkerPool, "Worker pool tick failed")}
                            >
                              Tick pool
                            </button>
                            <button onClick={() => setNotice("Review the Agent Actions panel and unified Report panel below.")}>
                              Evidence / actions / report
                            </button>
                          </div>
                        </div>
                      );
                    })()
                  ) : (
                    <div className="callout">
                      <p className="muted">Select a runtime session to load its cockpit, focus task, tool-loop and action queue.</p>
                      <button
                        disabled={!selectedRuntimeSession}
                        onClick={() => runAction(() => loadSelectedRuntimeSessionCockpit(), "Load session cockpit failed")}
                      >
                        Load cockpit
                      </button>
                    </div>
                  )}
                  <div className="form-grid three-col compact-form">
                    <label>
                      Session reason
                      <input
                        placeholder="why pause/continue/fork?"
                        value={runtimeSessionForm.reason}
                        onChange={(event) => setRuntimeSessionForm({ ...runtimeSessionForm, reason: event.target.value })}
                      />
                    </label>
                    <label>
                      Worker pool control
                      <select
                        value={runtimeSessionForm.workerPoolControl}
                        onChange={(event) => setRuntimeSessionForm({ ...runtimeSessionForm, workerPoolControl: event.target.value })}
                      >
                        <option value="unchanged">unchanged</option>
                        <option value="pause">pause pool</option>
                        <option value="resume">resume pool</option>
                      </select>
                    </label>
                    <label className="checkbox-line">
                      <input
                        type="checkbox"
                        checked={runtimeSessionForm.includeChildTasks}
                        onChange={(event) =>
                          setRuntimeSessionForm({ ...runtimeSessionForm, includeChildTasks: event.target.checked })
                        }
                      />
                      Include child tasks
                    </label>
                  </div>
                  <div className="button-row">
                    <button
                      onClick={() => runAction(() => controlSelectedRuntimeSession("pause"), "Pause runtime session failed")}
                      disabled={!selectedRuntimeSession || selectedRuntimeSession.status === "completed"}
                    >
                      Pause session
                    </button>
                    <button
                      className="primary"
                      onClick={() => runAction(() => controlSelectedRuntimeSession("continue"), "Continue runtime session failed")}
                      disabled={!selectedRuntimeSession || selectedRuntimeSession.status === "completed"}
                    >
                      Continue session
                    </button>
                    <button
                      onClick={() => runAction(() => controlSelectedRuntimeSession("fork"), "Fork runtime session failed")}
                      disabled={!selectedRuntimeSession}
                    >
                      Fork session
                    </button>
                  </div>
                  {selectedRuntimeSession ? (
                    <div className="summary-strip">
                      <span>{selectedRuntimeSession.agent_role}</span>
                      <span>root {compact(selectedRuntimeSession.root_task_id, 18)}</span>
                      <span>route {compact(selectedRuntimeSession.model_route, 24)}</span>
                      <span>events {selectedRuntimeSession.event_count}</span>
                      <span>checkpoints {selectedRuntimeSession.checkpoint_refs.length}</span>
                      <span>evidence {selectedRuntimeSession.evidence_refs.length}</span>
                    </div>
                  ) : null}
                </div>
                <ul className="compact-list">
                  {agentRuntime.sessions.slice(0, 8).map((session) => (
                    <li key={session.session_id}>
                      <div className="summary-strip">
                        <strong>{session.agent_role}</strong>
                        <Badge tone={session.status}>{session.status}</Badge>
                        {session.session_id === selectedRuntimeSessionId && <Badge tone="ok">selected</Badge>}
                      </div>
                      <p className="muted">
                        {compact(session.session_id, 42)} / route {compact(session.model_route, 24)} / root{" "}
                        {compact(session.root_task_id, 20)} / window {session.context_window.overflow_state}
                      </p>
                      <div className="button-row">
                        <button className="mini" onClick={() => setSelectedRuntimeSessionId(session.session_id)}>
                          Select
                        </button>
                        <button className="mini" onClick={() => setSelectedRuntimeTaskId(session.root_task_id)}>
                          Root task
                        </button>
                      </div>
                    </li>
                  ))}
                  {!agentRuntime.sessions.length && <Empty>No runtime sessions yet.</Empty>}
                </ul>
              </details>
              <details>
                <summary>Runtime notes</summary>
                <ul className="compact-list">
                  {agentRuntime.warnings.slice(0, 4).map((warning) => (
                    <li key={warning}>
                      <Badge tone="warn">warning</Badge> {compact(warning, 160)}
                    </li>
                  ))}
                  {agentRuntime.recommended_actions.slice(0, 4).map((action) => (
                    <li key={action}>{compact(action, 160)}</li>
                  ))}
                </ul>
              </details>
            </>
          ) : (
            <Empty>Load an engagement to inspect task, session, and context window state.</Empty>
          )}
        </Panel>

        <Panel title="Conversation Memory" eyebrow="Derived memory + annotation" span="span-4">
          {conversationMemory ? (
            <>
              <div className="summary-strip">
                <Badge tone={conversationMemory.metrics.overflow_state === "ok" ? "ok" : "warn"}>
                  {conversationMemory.metrics.overflow_state}
                </Badge>
                <span>{conversationMemory.query.agent_role}</span>
                <span>{conversationMemory.metrics.retained_item_count || 0} retained</span>
                <span>{conversationMemory.metrics.deferred_item_count || 0} deferred</span>
                <span>{conversationMemory.cache.cache_key.slice(0, 12) || "cache"}</span>
              </div>
              <div className="callout">
                <div className="worker-report-head">
                  <strong>Memory query</strong>
                  <div className="button-row">
                    <button className="mini" onClick={() => runAction(queryConversationMemory, "Query memory failed")}>
                      Query
                    </button>
                    <button className="mini" onClick={() => runAction(refreshConversationMemory, "Refresh memory failed")}>
                      Refresh
                    </button>
                    <button
                      className="mini"
                      onClick={() =>
                        setMemoryForm((current) => ({
                          ...current,
                          query: selectedMemoryItem?.summary || current.query,
                          tags: selectedMemoryItem?.tags.join(", ") || current.tags,
                        }))
                      }
                    >
                      Use selected
                    </button>
                  </div>
                </div>
                <div className="form-grid one-col compact-form">
                  <label>
                    Query
                    <input value={memoryForm.query} onChange={(event) => setMemoryForm({ ...memoryForm, query: event.target.value })} />
                  </label>
                  <label>
                    Agent role
                    <select
                      value={memoryForm.agentRole}
                      onChange={(event) =>
                        setMemoryForm({
                          ...memoryForm,
                          agentRole: event.target.value as NonNullable<ConversationMemoryQuery["agent_role"]>,
                        })
                      }
                    >
                      <option value="auto">auto</option>
                      <option value="supervisor">supervisor</option>
                      <option value="web_asset_intelligence">web_asset_intelligence</option>
                      <option value="host_pentest">host_pentest</option>
                    </select>
                  </label>
                  <div className="form-grid two-col">
                    <label>
                      Tags
                      <input
                        placeholder="comma separated"
                        value={memoryForm.tags}
                        onChange={(event) => setMemoryForm({ ...memoryForm, tags: event.target.value })}
                      />
                    </label>
                    <label>
                      Max items
                      <input
                        type="number"
                        min="1"
                        max="200"
                        value={memoryForm.maxItems}
                        onChange={(event) => setMemoryForm({ ...memoryForm, maxItems: event.target.value })}
                      />
                    </label>
                  </div>
                  <div className="form-grid two-col">
                    <label>
                      Max tokens
                      <input
                        type="number"
                        min="512"
                        value={memoryForm.maxMemoryTokens}
                        onChange={(event) => setMemoryForm({ ...memoryForm, maxMemoryTokens: event.target.value })}
                      />
                    </label>
                    <label>
                      Label
                      <input value={memoryForm.label} onChange={(event) => setMemoryForm({ ...memoryForm, label: event.target.value })} />
                    </label>
                  </div>
                  <label>
                    Note
                    <textarea
                      rows={3}
                      value={memoryForm.note}
                      onChange={(event) => setMemoryForm({ ...memoryForm, note: event.target.value })}
                    />
                  </label>
                  <div className="checkbox-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={memoryForm.includeDeferred}
                        onChange={(event) => setMemoryForm({ ...memoryForm, includeDeferred: event.target.checked })}
                      />
                      include deferred
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={memoryForm.pin}
                        onChange={(event) => setMemoryForm({ ...memoryForm, pin: event.target.checked })}
                      />
                      pin annotation
                    </label>
                  </div>
                  <label>
                    Priority override
                    <select
                      value={memoryForm.priorityOverride}
                      onChange={(event) => setMemoryForm({ ...memoryForm, priorityOverride: event.target.value })}
                    >
                      <option value="">No override</option>
                      <option value="pinned">pinned</option>
                      <option value="hot">hot</option>
                      <option value="warm">warm</option>
                      <option value="deferred">deferred</option>
                      <option value="archived">archived</option>
                    </select>
                  </label>
                </div>
                <p className="muted">{memoryNotice}</p>
              </div>
              <details open>
                <summary>Segments</summary>
                <ul className="compact-list">
                  {conversationMemory.segments.slice(0, 6).map((segment) => (
                    <li key={segment.segment_id}>
                      <div className="summary-strip">
                        <strong>{segment.title}</strong>
                        <Badge tone={segment.priority === "pinned" || segment.priority === "hot" ? "ok" : "warn"}>
                          {segment.priority}
                        </Badge>
                        <span>{segment.item_ids.length} items</span>
                      </div>
                      <p className="muted">{compact(segment.summary, 150)}</p>
                    </li>
                  ))}
                  {!conversationMemory.segments.length && <Empty>No segments yet.</Empty>}
                </ul>
              </details>
              <details open>
                <summary>Memory items</summary>
                <ul className="compact-list">
                  {conversationMemory.retained_items.slice(0, 8).map((item) => (
                    <li key={item.memory_id} className={item.memory_id === selectedMemoryId ? "row-selected" : ""}>
                      <div className="summary-strip">
                        <strong>{compact(item.summary, 50)}</strong>
                        <Badge tone={item.priority === "pinned" || item.priority === "hot" ? "ok" : item.priority === "warm" ? "warn" : "neutral"}>
                          {item.priority}
                        </Badge>
                        <span>{item.channel}</span>
                      </div>
                      <p className="muted">
                        {compact(item.retention_reason, 90)} · {item.token_estimate} tokens
                      </p>
                      <div className="button-row">
                        <button className="mini" onClick={() => selectMemoryItem(item)}>
                          Select
                        </button>
                      </div>
                    </li>
                  ))}
                  {!conversationMemory.retained_items.length && <Empty>No retained memory items.</Empty>}
                </ul>
              </details>
              <details open>
                <summary>Selected memory</summary>
                {selectedMemoryItem ? (
                  <div className="callout">
                    <div className="summary-strip">
                      <Badge tone={selectedMemoryItem.priority === "pinned" || selectedMemoryItem.priority === "hot" ? "ok" : "warn"}>
                        {selectedMemoryItem.priority}
                      </Badge>
                      <span>{selectedMemoryItem.event_type}</span>
                      <span>{selectedMemoryItem.channel}</span>
                    </div>
                    <p>{selectedMemoryItem.summary}</p>
                    <p className="muted">{selectedMemoryItem.detail}</p>
                    <div className="compact-list">
                      <p className="muted">Refs: {selectedMemoryItem.refs.join(", ") || "-"}</p>
                      <p className="muted">Tags: {selectedMemoryItem.tags.join(", ") || "-"}</p>
                      <p className="muted">Annotations: {selectedMemoryItem.annotations.map((item) => item.label).join(", ") || "-"}</p>
                    </div>
                    <div className="button-row">
                      <button className="primary" onClick={() => runAction(annotateConversationMemory, "Annotate memory failed")}>
                        Save annotation
                      </button>
                      <button
                        onClick={() =>
                          setMemoryForm((current) => ({
                            ...current,
                            label: selectedMemoryItem.priority === "pinned" ? "pinned_memory" : current.label,
                            note: selectedMemoryItem.summary,
                            tags: selectedMemoryItem.tags.join(", "),
                          }))
                        }
                      >
                        Load into editor
                      </button>
                    </div>
                  </div>
                ) : (
                  <Empty>Select a memory item.</Empty>
                )}
              </details>
              <details>
                <summary>Deferred items</summary>
                <ul className="compact-list">
                  {conversationMemory.deferred_items.slice(0, 6).map((item) => (
                    <li key={item.memory_id}>
                      <strong>{compact(item.summary, 60)}</strong>
                      <br />
                      <span className="muted">
                        {item.retention_reason} · {item.token_estimate} tokens
                      </span>
                    </li>
                  ))}
                </ul>
              </details>
            </>
          ) : (
            <Empty>Load an engagement to inspect conversation memory state.</Empty>
          )}
        </Panel>

        <Panel title="Conformance" eyebrow="Expected vs implemented" span="span-4">
          {conformance ? (
            <>
              <div className="summary-strip">
                <Badge tone={conformanceTone(conformance.overall_status)}>{conformance.overall_status}</Badge>
                <span>{conformance.alignment_score}% aligned</span>
                <span>{String(conformance.metrics.met_count || 0)} met</span>
                <span>{String(conformance.metrics.needs_runtime_validation_count || 0)} needs runtime</span>
              </div>
              <p className="muted">{conformance.summary}</p>
              <button onClick={() => currentEngagementId && runAction(() => refreshEngagement(currentEngagementId), "Refresh conformance failed")}>
                Refresh conformance
              </button>
              {conformance.top_gaps.length ? (
                <div className="warning-box">
                  {conformance.top_gaps.slice(0, 4).map((gap) => (
                    <p key={gap}>{compact(gap, 180)}</p>
                  ))}
                </div>
              ) : (
                <Empty>No tracked conformance gaps in the current report.</Empty>
              )}
              <div className="compact-list">
                {conformance.capabilities.map((capability) => (
                  <details key={capability.capability_id}>
                    <summary>
                      <Badge tone={conformanceTone(capability.status)}>{capability.status}</Badge> {capability.title}
                    </summary>
                    <p>
                      <strong>Expected:</strong> {capability.expected}
                    </p>
                    <p>
                      <strong>Implemented:</strong> {capability.implemented_as}
                    </p>
                    {capability.gaps.length ? (
                      <ul className="compact-list">
                        {capability.gaps.slice(0, 3).map((gap) => (
                          <li key={gap}>{compact(gap, 160)}</li>
                        ))}
                      </ul>
                    ) : null}
                    <p className="muted">
                      Evidence: {capability.evidence.slice(0, 4).join(" / ") || "-"}
                      <br />
                      Refs: {capability.source_refs.join(", ")}
                    </p>
                  </details>
                ))}
              </div>
              <details>
                <summary>Maintenance notes</summary>
                <ul className="compact-list">
                  {conformance.maintenance_notes.map((note) => (
                    <li key={note}>{note}</li>
                  ))}
                </ul>
              </details>
            </>
          ) : (
            <Empty>Create or select an engagement to compare implementation against the V2 target design.</Empty>
          )}
        </Panel>

        <Panel title="Offline Flow Eval" eyebrow="Development validation" span="span-4">
          <p className="muted">
            Run an isolated in-memory scenario to verify domain → Web surface → Host handoff flow without real LLM
            calls or Kali tools.
          </p>
          <button className="primary" onClick={() => runAction(runOfflineFlowEval, "Offline flow eval failed")}>
            Run flow eval
          </button>
          {flowEval ? (
            <>
              <div className="summary-strip">
                <Badge tone={flowEval.status === "passed" ? "ok" : flowEval.status === "warning" ? "warn" : "danger"}>
                  {flowEval.status}
                </Badge>
                <span>{flowEval.mutation_mode}</span>
                <span>{String(flowEval.metrics.step_count || 0)} steps</span>
                <span>{String(flowEval.metrics.assertion_count || 0)} assertions</span>
              </div>
              <p className="muted">{flowEval.summary}</p>
              <ol className="flow-steps compact-list">
                {flowEval.steps.map((step) => (
                  <li key={step.step_id}>
                    <Badge tone={step.status === "passed" ? "ok" : step.status === "warning" ? "warn" : "danger"}>
                      {step.status}
                    </Badge>
                    <strong>{step.title}</strong>
                    <span>{step.summary}</span>
                    <details>
                      <summary>Assertions and artifacts</summary>
                      <ul className="compact-list">
                        {step.assertions.map((assertion) => (
                          <li key={assertion.assertion_id}>
                            <Badge tone={assertion.status === "passed" ? "ok" : assertion.status === "warning" ? "warn" : "danger"}>
                              {assertion.status}
                            </Badge>
                            {assertion.message}
                            <br />
                            <span className="muted">
                              expected={compact(assertion.expected, 80)} / observed={compact(assertion.observed, 120)}
                            </span>
                          </li>
                        ))}
                      </ul>
                      <pre>{compact(json(step.artifacts), 1200)}</pre>
                    </details>
                  </li>
                ))}
              </ol>
              <details>
                <summary>Eval event lineage</summary>
                <pre>{flowEval.event_types.join("\n")}</pre>
              </details>
            </>
          ) : (
            <Empty>No offline eval has been run in this browser session.</Empty>
          )}
        </Panel>

        <Panel title="Readiness" eyebrow="Kali validation" span="span-4">
          {readiness ? (
            <>
              <div className="summary-strip">
                <Badge tone={readinessTone(readiness.overall_status)}>{readiness.overall_status}</Badge>
                <Badge tone={readiness.ready_for_kali_execution ? "ok" : "warn"}>
                  Kali {readiness.ready_for_kali_execution ? "ready" : "needs setup"}
                </Badge>
                <Badge tone={readiness.ready_for_stage2 ? "ok" : "warn"}>
                  Stage2 {readiness.ready_for_stage2 ? "ready" : "gated"}
                </Badge>
              </div>
              <div className="metric-grid">
                <span>{String(readiness.metrics.missing_tool_count || 0)} missing tools</span>
                <span>{String(readiness.metrics.host_evidence_sync_count || 0)} syncs</span>
                <span>{String(readiness.metrics.skill_draft_count || 0)} drafts</span>
                <span>{String(readiness.metrics.knowledge_source_count || 0)} knowledge</span>
              </div>
              {readiness.blockers.length > 0 && (
                <div className="warning-box">
                  {readiness.blockers.slice(0, 3).map((blocker) => (
                    <p key={blocker}>{blocker}</p>
                  ))}
                </div>
              )}
              <div className="compact-list">
                {readiness.categories.map((category) => (
                  <p key={category.category_id}>
                    <strong>{category.title}</strong> <Badge tone={readinessTone(category.status)}>{category.status}</Badge>
                    <span>
                      {category.summary}{" "}
                      {category.checks
                        .slice(0, 2)
                        .map((check) => `${check.title}: ${check.status}`)
                        .join(" / ")}
                    </span>
                  </p>
                ))}
              </div>
              <h3>Missing Kali tools</h3>
              <div className="compact-list">
                {readiness.install_hints
                  .filter((hint) => !hint.present)
                  .slice(0, 6)
                  .map((hint) => (
                    <p key={hint.tool}>
                      <strong>{hint.tool}</strong>
                      <span>
                        {hint.stage} · verify: {hint.verify_command}
                      </span>
                    </p>
                  ))}
                {!readiness.install_hints.some((hint) => !hint.present) && <Empty>Required tools are visible on PATH.</Empty>}
              </div>
            </>
          ) : (
            <Empty>Create an engagement to validate Kali readiness.</Empty>
          )}
        </Panel>

        <Panel title="Assets & Web surface" eyebrow="Stage 1" span="span-8">
          <div className="form-grid three-col">
            <label>
              Asset type
              <select value={assetForm.assetType} onChange={(event) => setAssetForm({ ...assetForm, assetType: event.target.value })}>
                {["subdomain", "url", "ip", "service"].map((type) => (
                  <option key={type} value={type}>
                    {type}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Value
              <input value={assetForm.value} onChange={(event) => setAssetForm({ ...assetForm, value: event.target.value })} />
            </label>
            <label>
              Risk flag
              <select value={assetForm.riskFlag} onChange={(event) => setAssetForm({ ...assetForm, riskFlag: event.target.value })}>
                {["", "cdn", "shared_ip", "cross_domain_redirect", "third_party_saas"].map((flag) => (
                  <option key={flag || "none"} value={flag}>
                    {flag || "none"}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="button-row">
            <button onClick={() => runAction(ingestCandidateAsset, "Asset ingest failed")}>Ingest candidate</button>
            <button disabled={!selectedAssetIds.length} onClick={() => runAction(approveSelectedAssets, "Approve failed")}>
              Approve selected
            </button>
            <button disabled={!selectedAssetIds.length} onClick={() => runAction(rejectSelectedAssets, "Reject failed")}>
              Reject selected
            </button>
            <button onClick={() => setSelectedAssetIds(assets.map((asset) => asset.asset_id))}>Select all</button>
            <button onClick={() => setSelectedAssetIds([])}>Clear</button>
          </div>
          <div className="table-shell">
            <table>
              <thead>
                <tr>
                  <th></th>
                  <th>Type</th>
                  <th>Value</th>
                  <th>Status</th>
                  <th>Ownership</th>
                  <th>Flags</th>
                </tr>
              </thead>
              <tbody>
                {assets.length ? (
                  assets.map((asset) => (
                    <tr key={asset.asset_id}>
                      <td>
                        <input
                          type="checkbox"
                          checked={selectedAssetIds.includes(asset.asset_id)}
                          onChange={() => toggleAsset(asset.asset_id)}
                        />
                      </td>
                      <td>{asset.asset_type}</td>
                      <td>{asset.value}</td>
                      <td>
                        <Badge tone={asset.status}>{asset.status}</Badge>
                      </td>
                      <td>{asset.ownership_confidence}</td>
                      <td>{asset.risk_flags?.join(", ") || "-"}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={6}>No assets yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="gate-grid">
            <div className="gate-card">
              <strong>Selected assets</strong>
              <span>{selectedAssets.length}</span>
              <small>Operator-picked candidates for approval, probing or handoff.</small>
            </div>
            <div className="gate-card">
              <strong>Need approval</strong>
              <span>{selectedPendingApproval.length}</span>
              <small>Candidate/rejected assets cannot enter active Web probing.</small>
            </div>
            <div className="gate-card">
              <strong>Need Web assessment</strong>
              <span>{selectedMissingAssessment.length}</span>
              <small>Web/domain targets need Web coverage; direct IP/service targets can continue after approval.</small>
            </div>
            <div className="gate-card">
              <strong>Handoff-ready</strong>
              <span>{selectedReadyForHandoff.length}</span>
              <small>Approved direct Host or Web-covered assets can prepare isolated Host runs.</small>
            </div>
          </div>

          <h3>Discovery and safe probes</h3>
          <div className="tool-health">
            <div>
              <strong>Passive recon tools</strong>
              <div className="tool-badges">
                {passiveTools.map((tool) => (
                  <Badge key={tool.binary} tone={tool.available ? "ok" : "warn"}>
                    {tool.binary}
                  </Badge>
                ))}
                {!passiveTools.length && <span className="muted">not inspected</span>}
              </div>
            </div>
            <div>
              <strong>Web surface tools</strong>
              <div className="tool-badges">
                {webTools.map((tool) => (
                  <Badge key={tool.binary} tone={tool.available ? "ok" : "warn"}>
                    {tool.binary}
                  </Badge>
                ))}
                {!webTools.length && <span className="muted">not inspected</span>}
              </div>
            </div>
            <button onClick={() => runAction(refreshGlobal, "Tool inspection failed")}>Refresh tool status</button>
          </div>
          {(missingPassiveTools.length > 0 || missingWebTools.length > 0) && (
            <p className="muted">
              Missing tools are allowed during dry-run, but real Kali execution should install/configure:{" "}
              {[...missingPassiveTools, ...missingWebTools].join(", ")}.
            </p>
          )}
          <div className="form-grid three-col">
            <label>
              Passive connectors
              <input
                value={passiveForm.connectorNames}
                onChange={(event) => setPassiveForm({ ...passiveForm, connectorNames: event.target.value })}
              />
            </label>
            <label>
              Max probe assets
              <input value={probeForm.maxAssets} onChange={(event) => setProbeForm({ ...probeForm, maxAssets: event.target.value })} />
            </label>
            <label>
              Selection
              <input readOnly value={`${selectedAssetIds.length} selected`} />
            </label>
          </div>
          <div className="toggle-grid">
            {[
              ["Passive dry-run", passiveForm.dryRun, (value: boolean) => setPassiveForm({ ...passiveForm, dryRun: value })],
              ["Ingest candidates", passiveForm.ingestCandidates, (value: boolean) => setPassiveForm({ ...passiveForm, ingestCandidates: value })],
              ["Web dry-run", probeForm.dryRun, (value: boolean) => setProbeForm({ ...probeForm, dryRun: value })],
              ["tlsx", probeForm.includeTlsx, (value: boolean) => setProbeForm({ ...probeForm, includeTlsx: value })],
              ["wafw00f", probeForm.includeWafw00f, (value: boolean) => setProbeForm({ ...probeForm, includeWafw00f: value })],
              ["cdncheck", probeForm.includeCdncheck, (value: boolean) => setProbeForm({ ...probeForm, includeCdncheck: value })],
              ["katana", probeForm.includeKatana, (value: boolean) => setProbeForm({ ...probeForm, includeKatana: value })],
              ["Nuclei safe", probeForm.includeNucleiSafe, (value: boolean) => setProbeForm({ ...probeForm, includeNucleiSafe: value })],
              ["naabu", probeForm.includeNaabu, (value: boolean) => setProbeForm({ ...probeForm, includeNaabu: value })],
              ["Nmap light", probeForm.includeNmap, (value: boolean) => setProbeForm({ ...probeForm, includeNmap: value })],
            ].map(([label, checked, onChange]) => (
              <label className="inline-toggle" key={String(label)}>
                <input
                  type="checkbox"
                  checked={Boolean(checked)}
                  onChange={(event) => (onChange as (value: boolean) => void)(event.target.checked)}
                />
                {String(label)}
              </label>
            ))}
          </div>
          <div className="button-row">
            <button onClick={() => runAction(runPassiveDiscovery, "Passive discovery failed")}>Run passive discovery</button>
            <button
              className="primary"
              disabled={!selectedAssets.length || selectedPendingApproval.length > 0}
              onClick={() => runAction(runWebSurfaceProbe, "Web probe failed")}
            >
              Run Web surface probe
            </button>
            <button disabled={!selectedReadyForHandoff.length} onClick={() => runAction(previewHandoff, "Handoff preview failed")}>
              Preview handoff
            </button>
            <button disabled={!selectedReadyForHandoff.length} onClick={() => runAction(prepareHostRuns, "Prepare Host run failed")}>
              Prepare Host run
            </button>
          </div>
        </Panel>

        <Panel title="Web Assessment" eyebrow="Surface + findings" span="span-4">
          {webAssessment?.assessment_present ? (
            <>
              <div className="metric-grid">
                <span>{webAssessment.asset_ids.length} assessed assets</span>
                <span>{webAssessment.web_surface.urls.length} URLs</span>
                <span>{webAssessment.candidate_findings.length} candidates</span>
                <span>{webAssessment.evidence_refs.length} evidence refs</span>
              </div>
              {lastWebProbe ? (
                <div className="agent-run-card">
                  <div>
                    <span className="eyebrow">Latest Web Agent run</span>
                    <p className="muted">
                      {lastWebProbe.run.run_id} · context{" "}
                      {compact(lastWebProbe.run.agent_context?.context_fingerprint || "-", 18)}
                    </p>
                    {lastWebProbe.run.agent_context ? (
                      <div className="summary-strip">
                        <span>{lastWebProbe.run.agent_context.autonomy_mode || "autonomy n/a"}</span>
                        <span>tools {lastWebProbe.run.agent_context.callable_tool_ids.length}</span>
                        <span>missing {lastWebProbe.run.agent_context.missing_tool_ids.length}</span>
                        <span>{lastWebProbe.run.agent_context.current_phase || "phase n/a"}</span>
                      </div>
                    ) : null}
                  </div>
                  <div className="worker-report-grid">
                    {lastWebProbe.run.worker_reports.slice(0, 4).map((report, index) => (
                      <div className="worker-report" key={`${report.worker_name}-${report.asset_id || "run"}-${index}`}>
                        <div className="worker-report-head">
                          <strong>{report.worker_name}</strong>
                          <Badge tone={report.status}>{report.status}</Badge>
                        </div>
                        <small>
                          planned {report.planned_command_count} / executed {report.executed_command_count} / failures{" "}
                          {report.failure_count}
                        </small>
                        {report.recommended_next_steps.length ? (
                          <p className="muted">{report.recommended_next_steps.slice(0, 2).join(" / ")}</p>
                        ) : null}
                      </div>
                    ))}
                  </div>
                  {lastWebProbe.run.command_failures.length ? (
                    <>
                      <h3>Failure attribution</h3>
                      <ul className="compact-list">
                        {lastWebProbe.run.command_failures.slice(0, 4).map((failure) => (
                          <li key={`${failure.asset_id}-${failure.tool_name}-${failure.failure_category}`}>
                            <strong>{failure.tool_name}</strong>{" "}
                            <Badge tone="warn">{failure.failure_category}</Badge> {compact(failure.repair_hint, 140)}
                          </li>
                        ))}
                      </ul>
                    </>
                  ) : null}
                  {lastWebProbe.run.repair_plan && lastWebProbe.run.repair_plan.action_count ? (
                    <div className="repair-plan">
                      <div className="worker-report-head">
                        <h3>Repair plan</h3>
                        <Badge tone={lastWebProbe.run.repair_plan.requires_user_confirmation ? "warn" : "ok"}>
                          {lastWebProbe.run.repair_plan.status}
                        </Badge>
                      </div>
                      <p className="muted">{lastWebProbe.run.repair_plan.resume_instruction}</p>
                      <ul className="compact-list">
                        {lastWebProbe.run.repair_plan.actions.slice(0, 3).map((action) => (
                          <li key={action.action_id}>
                            <strong>{action.title}</strong>{" "}
                            <Badge tone={action.requires_user_confirmation ? "warn" : "ready"}>
                              {action.requires_user_confirmation ? "user review" : "agent retry"}
                            </Badge>
                            <br />
                            <span className="muted">
                              {compact(action.operator_action, 150)}
                              {action.tool_names.length ? ` / tools: ${action.tool_names.join(", ")}` : ""}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </div>
              ) : null}
              <h3>Technologies</h3>
              <p className="muted">{webAssessment.web_surface.technologies.join(", ") || "-"}</p>
              <h3>Attack surface</h3>
              <div className="surface-grid">
                <span>API {webAssessment.web_surface.api_endpoints.length}</span>
                <span>Admin {webAssessment.web_surface.admin_interfaces.length}</span>
                <span>Login {webAssessment.web_surface.login_interfaces.length}</span>
                <span>Exposure {webAssessment.web_surface.exposure_signals.length}</span>
              </div>
              <ul className="compact-list">
                {[
                  ...webAssessment.web_surface.api_endpoints.slice(0, 2),
                  ...webAssessment.web_surface.admin_interfaces.slice(0, 2),
                  ...webAssessment.web_surface.login_interfaces.slice(0, 2),
                  ...webAssessment.web_surface.exposure_signals.slice(0, 2),
                ].map((item) => (
                  <li key={item}>{compact(item, 90)}</li>
                ))}
              </ul>
              <h3>Findings</h3>
              <ul className="compact-list">
                {webAssessment.candidate_findings.map((finding: CandidateFinding) => (
                  <li key={finding.finding_id}>
                    <strong>{finding.category}</strong> / {finding.severity_signal}: {finding.title}
                  </li>
                ))}
              </ul>
              <h3>Asset graph</h3>
              <p className="muted">
                {assetGraph?.nodes.length || 0} nodes / {assetGraph?.edges.length || 0} relation edges
              </p>
              <AssetGraphViz
                graph={assetGraph}
                selectedAssetIds={selectedAssetIds}
                onToggleAsset={toggleAsset}
              />
            </>
          ) : (
            <Empty>Run Web surface probe for Web/domain targets, or approve a direct IP/service target for Stage 2.</Empty>
          )}
        </Panel>

        <Panel title="Agent Actions" eyebrow="Repair queue" span="span-4">
          <div className="metric-grid">
            <span>{agentActionMetrics.total || agentActions.length} total</span>
            <span>{agentActionMetrics.awaiting_user || 0} awaiting user</span>
            <span>{agentActionMetrics.ready_for_retry || 0} ready retry</span>
            <span>{agentActionMetrics.auto_retry_eligible || 0} auto-safe</span>
          </div>
          {agentActions.length ? (
            <ul className="compact-list">
              {agentActions.slice(0, 5).map((action) => {
                const terminal = ["completed", "rejected", "superseded"].includes(action.status);
                const isHostAction = action.agent_role === "host_pentest" && Boolean(action.source_run_id);
                const runtimeTaskId = runtimeActionTaskId(action);
                const isRuntimeTaskAction = Boolean(runtimeTaskId) && action.source_plan_id?.startsWith("runtime-task:");
                const isWebRetryAction =
                  action.agent_role === "web_asset_intelligence" && !isRuntimeTaskAction;
                return (
                <li key={action.action_id}>
                  <div className="worker-report-head">
                    <strong>{action.title}</strong>
                    <Badge tone={actionStatusTone(action.status)}>{action.status}</Badge>
                  </div>
                  <span className="muted action-summary">
                    {compact(action.operator_action, 150)}
                    {action.tool_names.length ? ` / tools: ${action.tool_names.join(", ")}` : ""}
                  </span>
                  <small>
                    {action.agent_role} · {action.risk} · assets {action.affected_asset_ids.length || "-"}
                  </small>
                  <div className="button-row action-buttons">
                    <button
                      disabled={busy || terminal || action.status === "ready_for_retry"}
                      onClick={() => runAction(() => decideAgentAction(action, "approve"), "Agent action approval failed")}
                    >
                      Approve
                    </button>
                    <button
                      disabled={busy || terminal}
                      onClick={() => runAction(() => decideAgentAction(action, "reject"), "Agent action rejection failed")}
                    >
                      Reject
                    </button>
                      <button
                        disabled={busy || terminal}
                        onClick={() => runAction(() => decideAgentAction(action, "complete"), "Agent action completion failed")}
                      >
                        Complete
                      </button>
                      {isWebRetryAction ? (
                        <>
                          <button
                            disabled={busy || action.status !== "ready_for_retry"}
                            onClick={() => runAction(() => previewAgentActionRetry(action), "Retry preview failed")}
                          >
                            Preview retry
                          </button>
                          <button
                            className="primary"
                            disabled={busy || action.status !== "ready_for_retry"}
                            onClick={() => runAction(() => runAgentActionRetry(action), "Safe retry failed")}
                          >
                            Run safe retry
                          </button>
                        </>
                      ) : null}
                      {isRuntimeTaskAction ? (
                        <button
                          className={action.status === "ready_for_retry" ? "primary" : ""}
                          disabled={busy || terminal || action.status !== "ready_for_retry"}
                          onClick={() => runAction(() => retryRuntimeTaskFromAction(action), "Runtime task retry failed")}
                        >
                          Retry runtime task
                        </button>
                      ) : null}
                      {isHostAction ? (
                        <>
                          <button
                            disabled={busy}
                            onClick={() => runAction(() => focusHostAgentAction(action), "Focus Host run failed")}
                          >
                            Focus Host run
                          </button>
                          {action.action_type === "prepare_host_resume" ? (
                            <button
                              className="primary"
                              disabled={busy || terminal}
                              onClick={() => runAction(() => prepareResumeFromHostAction(action), "Prepare Host resume failed")}
                            >
                              Prepare resume
                            </button>
                          ) : null}
                          {action.action_type === "sync_host_evidence" ? (
                            <button
                              className="primary"
                              disabled={busy || terminal}
                              onClick={() => runAction(() => syncHostEvidenceFromAction(action), "Sync Host evidence failed")}
                            >
                              Sync evidence
                            </button>
                          ) : null}
                        </>
                      ) : null}
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : (
            <Empty>No repair/action candidates yet. Failed Web or Host Agent steps will create reviewable actions here.</Empty>
          )}
          {agentActionRetryPreview ? (
            <div className="retry-preview">
              <div className="worker-report-head">
                <strong>Retry preview</strong>
                <Badge tone={agentActionRetryPreview.ready ? "ok" : "warn"}>
                  {agentActionRetryPreview.ready ? "ready" : "blocked"}
                </Badge>
              </div>
              <p className="muted">
                assets {agentActionRetryPreview.asset_ids.length} · commands{" "}
                {agentActionRetryPreview.planned_commands.length}
              </p>
              {agentActionRetryPreview.blockers.length ? (
                <ul className="compact-list">
                  {agentActionRetryPreview.blockers.slice(0, 3).map((blocker) => (
                    <li key={blocker}>{blocker}</li>
                  ))}
                </ul>
              ) : (
                <ul className="compact-list">
                  {agentActionRetryPreview.planned_commands.slice(0, 3).map((command, index) => (
                    <li key={`${command.tool_name}-${index}`}>
                      <strong>{command.tool_name}</strong> {compact(command.argv.join(" "), 140)}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : null}
        </Panel>

        <Panel title="Knowledge Gateway" eyebrow="RAG context" span="span-6">
          <label>
            Search query
            <input
              value={knowledgeForm.query}
              onChange={(event) => setKnowledgeForm({ ...knowledgeForm, query: event.target.value })}
            />
          </label>
          <div className="button-row">
            <button className="primary" onClick={() => runAction(() => searchKnowledge(false), "Knowledge search failed")}>
              Search
            </button>
            <button onClick={() => runAction(() => searchKnowledge(true), "Context search failed")}>Use current context</button>
          </div>
          <div className="callout subtle">
            <h3>Online Search Gateway</h3>
            <p className="muted">
              Network results are imported as untrusted Knowledge with URL, retrieval time, TTL and hash; Agents can cite
              them but cannot turn them directly into executable commands.
            </p>
            <div className="form-grid two-col">
              <label>
                Provider
                <select
                  value={knowledgeOnlineForm.provider}
                  onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, provider: event.target.value })}
                >
                  {ONLINE_SEARCH_PROVIDERS.map((provider) => (
                    <option key={provider} value={provider}>{provider}</option>
                  ))}
                </select>
              </label>
              <label>
                Max results
                <input
                  value={knowledgeOnlineForm.maxResults}
                  onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, maxResults: event.target.value })}
                />
              </label>
              <label>
                Base URL
                <input
                  placeholder="optional, e.g. SearXNG URL"
                  value={knowledgeOnlineForm.baseUrl}
                  onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, baseUrl: event.target.value })}
                />
              </label>
              <label>
                API key env
                <input
                  placeholder="optional, e.g. TAVILY_API_KEY"
                  value={knowledgeOnlineForm.apiKeyEnv}
                  onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, apiKeyEnv: event.target.value })}
                />
              </label>
              <label>
                TTL seconds
                <input
                  value={knowledgeOnlineForm.ttlSeconds}
                  onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, ttlSeconds: event.target.value })}
                />
              </label>
              <label>
                Tags
                <input
                  value={knowledgeOnlineForm.tags}
                  onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, tags: event.target.value })}
                />
              </label>
            </div>
            <label>
              Online query
              <input
                value={knowledgeOnlineForm.query}
                onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, query: event.target.value })}
              />
            </label>
            <label className="checkbox-line">
              <input
                type="checkbox"
                checked={knowledgeOnlineForm.persistResults}
                onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, persistResults: event.target.checked })}
              />
              Persist results into runtime Knowledge
            </label>
            <button onClick={() => runAction(runOnlineKnowledgeSearch, "Online Knowledge search failed")}>
              Search online and ingest
            </button>
            {lastOnlineSearch ? (
              <ul className="compact-list">
                {lastOnlineSearch.search.results.slice(0, 3).map((result) => (
                  <li key={result.result_id}>
                    <strong>{result.title}</strong>
                    <small>{compact(result.url, 96)} · {result.source_id}</small>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
          <p className="muted">{knowledgeNotice}</p>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Chunk</th>
                  <th>Trust</th>
                  <th>Score</th>
                </tr>
              </thead>
              <tbody>
                {knowledgeHits.length ? (
                  knowledgeHits.map((hit) => (
                    <tr key={`${hit.source.source_id}:${hit.chunk.chunk_id}`}>
                      <td>{hit.source.title}</td>
                      <td>{compact(hit.chunk.text, 120)}</td>
                      <td>{hit.citation.trust_level} / {hit.citation.ttl_state}</td>
                      <td>{hit.score}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>No search hit yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <h3>Index runs</h3>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Created</th>
                  <th>Backend</th>
                  <th>Sources</th>
                  <th>Chunks</th>
                  <th>Embeddings</th>
                </tr>
              </thead>
              <tbody>
                {knowledgeIndexRuns.length ? (
                  knowledgeIndexRuns.slice(0, 5).map((run) => (
                    <tr key={run.index_id}>
                      <td>{compact(run.created_at, 24)}</td>
                      <td>
                        {run.backend}
                        <br />
                        <small>{run.embedding_provider || "no embedding"} {run.embedding_model || ""}</small>
                      </td>
                      <td>{run.source_count}</td>
                      <td>{run.chunk_count}</td>
                      <td>{run.embedding_count}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5}>No SQL index run yet. Configure a database URL and rebuild the index.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title="Knowledge Catalog" eyebrow="Runtime knowledge" span="span-6">
          <div className="form-grid two-col">
            <label>
              Source ID
              <input value={knowledgeForm.sourceId} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, sourceId: event.target.value })} />
            </label>
            <label>
              Title
              <input value={knowledgeForm.title} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, title: event.target.value })} />
            </label>
            <label>
              Tags
              <input value={knowledgeForm.tags} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, tags: event.target.value })} />
            </label>
            <label>
              Status
              <select value={knowledgeForm.status} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, status: event.target.value })}>
                {KNOWLEDGE_STATUSES.map((status) => (
                  <option key={status} value={status}>{status}</option>
                ))}
              </select>
            </label>
          </div>
          <label>
            Summary
            <input value={knowledgeForm.summary} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, summary: event.target.value })} />
          </label>
          <label>
            Body
            <textarea value={knowledgeForm.body} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, body: event.target.value })} />
          </label>
          <div className="button-row">
            <button className="primary" onClick={() => runAction(importKnowledgeSource, "Import knowledge failed")}>
              Import/update source
            </button>
            <button onClick={() => runAction(refreshKnowledgeCatalog, "Catalog refresh failed")}>Refresh catalog</button>
            <button onClick={() => runAction(reindexKnowledge, "Reindex failed")}>Rebuild index</button>
          </div>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Status</th>
                  <th>Chunks</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {knowledgeCatalog.length ? (
                  knowledgeCatalog.map((entry) => (
                    <tr key={entry.source.source_id}>
                      <td>{entry.source.source_id}<br /><small>{entry.source.title}</small></td>
                      <td><Badge tone={entry.source.status}>{entry.source.status}</Badge></td>
                      <td>{entry.chunk_count}</td>
                      <td>
                        {["active", "disabled", "deprecated"].map((status) => (
                          <button
                            className="mini"
                            key={status}
                            disabled={entry.source.status === status}
                            onClick={() => runAction(() => updateKnowledgeStatus(entry.source.source_id, status))}
                          >
                            {status}
                          </button>
                        ))}
                        <button
                          className="mini"
                          onClick={() => runAction(() => loadKnowledgeVersions(entry.source.source_id), "Load knowledge versions failed")}
                        >
                          versions
                        </button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>No catalog entry yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {knowledgeVersionState.sourceId ? (
            <div className="callout subtle">
              <h3>Version history: {knowledgeVersionState.sourceId}</h3>
              <div className="table-shell compact-table">
                <table>
                  <thead>
                    <tr>
                      <th>Version</th>
                      <th>Status</th>
                      <th>Updated</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {knowledgeVersionState.versions.length ? (
                      knowledgeVersionState.versions.map((version) => (
                        <tr key={version.version_id}>
                          <td>
                            {version.version_id}
                            {version.is_current ? <Badge tone="ok">current</Badge> : null}
                            <br />
                            <small>{version.source_version} · {version.content_sha256.slice(0, 12)}</small>
                          </td>
                          <td>{version.status}</td>
                          <td>{compact(version.archived_at || version.updated_at || "-", 24)}</td>
                          <td>
                            {!version.is_current ? (
                              <>
                                <button
                                  className="mini"
                                  onClick={() =>
                                    runAction(
                                      () => diffKnowledgeAgainstCurrent(knowledgeVersionState.sourceId, version.version_id),
                                      "Knowledge diff failed",
                                    )
                                  }
                                >
                                  diff
                                </button>
                                <button
                                  className="mini"
                                  onClick={() =>
                                    runAction(
                                      () => rollbackKnowledgeSource(knowledgeVersionState.sourceId, version.version_id),
                                      "Knowledge rollback failed",
                                    )
                                  }
                                >
                                  rollback
                                </button>
                              </>
                            ) : (
                              <span className="muted">active file</span>
                            )}
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={4}>No version history yet. Import/update this runtime source once to create history.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
              {knowledgeVersionState.diff ? (
                <pre className="code-block">{knowledgeVersionState.diff.unified_diff || "No changes."}</pre>
              ) : null}
            </div>
          ) : null}
        </Panel>

        <Panel title="Skills" eyebrow="Reusable experience" span="span-6">
          <div className="button-row">
            <button className="primary" onClick={() => runAction(recommendSkills, "Skill recommendation failed")}>
              Recommend skills
            </button>
            <button onClick={() => runAction(refreshSkillDrafts, "Draft refresh failed")}>Refresh drafts</button>
          </div>
          <p className="muted">{skillNotice}</p>
          <h3>Recommendations</h3>
          <div className="card-list">
            {skillRecommendations.length ? (
              skillRecommendations.map((item) => (
                <label className="skill-pick" key={item.skill.name}>
                  <input
                    type="checkbox"
                    checked={selectedSkillRefs.includes(item.skill.name)}
                    onChange={() => toggleSkill(item.skill.name)}
                  />
                  <span>
                    <strong>{item.skill.title || item.skill.name}</strong>
                    <small>{item.skill.summary}</small>
                    <em>{item.reasons.join(", ")}</em>
                  </span>
                  <Badge tone="ok">{item.score}</Badge>
                </label>
              ))
            ) : (
              <Empty>No recommended Skill yet.</Empty>
            )}
          </div>
          <h3>Distill draft</h3>
          <div className="form-grid two-col">
            <label>
              Draft name
              <input value={skillForm.draftName} onChange={(event) => setSkillForm({ ...skillForm, draftName: event.target.value })} />
            </label>
            <label>
              Success level
              <select
                value={skillForm.successLevel}
                onChange={(event) => setSkillForm({ ...skillForm, successLevel: event.target.value })}
              >
                {SKILL_SUCCESS_LEVELS.map((level) => (
                  <option key={level} value={level}>{level}</option>
                ))}
              </select>
            </label>
          </div>
          <button onClick={() => runAction(generateSkillDraft, "Generate Skill draft failed")}>Generate Skill draft</button>
          <h3>Drafts</h3>
          <div className="card-list">
            {skillDrafts.length ? (
              skillDrafts.map((draft) => (
                <div className="skill-card" key={draft.name}>
                  <div>
                    <strong>{draft.title || draft.name}</strong>
                    <small>{draft.summary}</small>
                    <em>{draft.checks.map((check) => `${check.passed ? "OK" : "FAIL"} ${check.check_id}`).join(" / ")}</em>
                  </div>
                  <button
                    disabled={!draft.ready_for_review}
                    onClick={() => runAction(() => approveSkillDraft(draft.name), "Approve Skill draft failed")}
                  >
                    Approve
                  </button>
                </div>
              ))
            ) : (
              <Empty>No draft yet.</Empty>
            )}
          </div>
          <h3>Approved Skills</h3>
          <div className="card-list">
            {approvedSkills.length ? (
              approvedSkills.map((skill) => (
                <div className="skill-card" key={skill.name}>
                  <div>
                    <strong>{skill.title || skill.name}</strong>
                    <small>{skill.summary}</small>
                    <em>{skill.name}@{skill.version} · {skill.status}</em>
                  </div>
                  <div className="button-row">
                    <button
                      className="mini"
                      onClick={() => {
                        setSkillLifecycleForm((current) => ({ ...current, selectedSkill: skill.name }));
                        runAction(() => exportSelectedSkill(skill.name), "Export Skill failed");
                      }}
                    >
                      export
                    </button>
                    <button
                      className="mini"
                      onClick={() => {
                        setSkillLifecycleForm((current) => ({ ...current, selectedSkill: skill.name }));
                        runAction(() => evaluateSelectedSkill(skill.name), "Evaluate Skill failed");
                      }}
                    >
                      eval
                    </button>
                  </div>
                </div>
              ))
            ) : (
              <Empty>No approved Skill yet.</Empty>
            )}
          </div>
          <h3>Lifecycle & offline eval</h3>
          <div className="form-grid two-col">
            <label>
              Skill name
              <input
                value={skillLifecycleForm.selectedSkill}
                onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, selectedSkill: event.target.value })}
              />
            </label>
            <label>
              New status
              <select
                value={skillLifecycleForm.status}
                onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, status: event.target.value })}
              >
                {SKILL_STATUSES.map((status) => (
                  <option key={status} value={status}>{status}</option>
                ))}
              </select>
            </label>
            <label>
              Eval technologies
              <input
                value={skillLifecycleForm.evalTechnologies}
                onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalTechnologies: event.target.value })}
              />
            </label>
            <label>
              Eval services
              <input
                value={skillLifecycleForm.evalServices}
                onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalServices: event.target.value })}
              />
            </label>
            <label>
              Eval families
              <input
                value={skillLifecycleForm.evalFamilies}
                onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalFamilies: event.target.value })}
              />
            </label>
            <label>
              Eval evidence refs
              <input
                value={skillLifecycleForm.evalEvidenceRefs}
                onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalEvidenceRefs: event.target.value })}
              />
            </label>
          </div>
          <div className="button-row">
            <button onClick={() => runAction(() => updateSelectedSkillStatus(), "Update Skill status failed")}>
              Update status
            </button>
            <button onClick={() => runAction(() => exportSelectedSkill(), "Export Skill failed")}>Export</button>
            <button onClick={() => runAction(() => evaluateSelectedSkill(), "Evaluate Skill failed")}>Evaluate</button>
            <button onClick={() => runAction(() => loadSkillVersions(), "Load Skill versions failed")}>Versions</button>
            <button onClick={() => runAction(() => refreshSkillEvaluations(), "Refresh Skill evals failed")}>Refresh evals</button>
          </div>
          <label>
            Skill Markdown import/export
            <textarea
              value={skillLifecycleForm.importMarkdown}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, importMarkdown: event.target.value })}
            />
          </label>
          <button onClick={() => runAction(importSkillMarkdown, "Import Skill failed")}>Import Skill Markdown</button>
          {lastSkillExport ? (
            <p className="muted">
              Last export: {lastSkillExport.skill.name}@{lastSkillExport.skill.version} · {lastSkillExport.markdown_sha256.slice(0, 16)}
            </p>
          ) : null}
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Eval</th>
                  <th>Skill</th>
                  <th>Status</th>
                  <th>Checks</th>
                </tr>
              </thead>
              <tbody>
                {skillEvaluations.length ? (
                  skillEvaluations.slice(0, 8).map((record) => (
                    <tr key={record.eval_id}>
                      <td>{compact(record.eval_id, 24)}<br /><small>{compact(record.created_at, 24)}</small></td>
                      <td>{record.skill_name}@{record.skill_version}</td>
                      <td><Badge tone={record.status === "passed" ? "ok" : record.status === "failed" ? "bad" : "warn"}>{record.status} {record.score}</Badge></td>
                      <td>{record.checks.map((check) => `${check.passed ? "OK" : "FAIL"} ${check.check_id}`).join(" / ")}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>No Skill evaluation record yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {skillVersionState.skillName ? (
            <div className="callout subtle">
              <h3>Skill version history: {skillVersionState.skillName}</h3>
              <div className="table-shell compact-table">
                <table>
                  <thead>
                    <tr>
                      <th>Version</th>
                      <th>Status</th>
                      <th>Updated</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {skillVersionState.versions.length ? (
                      skillVersionState.versions.map((version) => (
                        <tr key={version.version_id}>
                          <td>
                            {version.version_id}
                            {version.is_current ? <Badge tone="ok">current</Badge> : null}
                            <br />
                            <small>{version.skill_version} · {version.markdown_sha256.slice(0, 12)}</small>
                          </td>
                          <td>{version.status}</td>
                          <td>{compact(version.archived_at || version.updated_at || "-", 24)}</td>
                          <td>
                            {!version.is_current ? (
                              <>
                                <button
                                  className="mini"
                                  onClick={() =>
                                    runAction(
                                      () => diffSkillAgainstCurrent(skillVersionState.skillName, version.version_id),
                                      "Skill diff failed",
                                    )
                                  }
                                >
                                  diff
                                </button>
                                <button
                                  className="mini"
                                  onClick={() =>
                                    runAction(
                                      () => rollbackSelectedSkill(skillVersionState.skillName, version.version_id),
                                      "Skill rollback failed",
                                    )
                                  }
                                >
                                  rollback
                                </button>
                              </>
                            ) : (
                              <span className="muted">active file</span>
                            )}
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={4}>No Skill version history yet. Import or update this runtime Skill once.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
              {skillVersionState.diff ? (
                <pre className="code-block">{skillVersionState.diff.unified_diff || "No changes."}</pre>
              ) : null}
            </div>
          ) : null}
        </Panel>

        <Panel title="Evidence & Host runs" eyebrow="Stage 2" span="span-6">
          {!hostModelReady && (
            <div className="warning-box">
              Configure the Host Pentest Agent model profile before starting real Host Agent runs. Prepared runs remain reviewable.
            </div>
          )}
          {selectedSkillRefs.length > 0 && (
            <p className="muted">Selected Skill refs for next handoff: {selectedSkillRefs.join(", ")}</p>
          )}
          <p className="muted">
            Recovery focus: {selectedHostRun ? `${selectedHostRun.run_id} · ${hostRunTargetLabel(selectedHostRun)}` : recoveryNotice}
          </p>
          {selectedHostRun ? (
            <div className="callout">
              <div className="worker-report-head">
                <strong>Host LangGraph proof-loop</strong>
                <Badge tone={hostStageState?.state.status === "running" ? "ok" : hostStageState?.state.status === "blocked" ? "warn" : "neutral"}>
                  {hostStageState?.state.status || "not loaded"}
                </Badge>
              </div>
              {hostStageState ? (
                <>
                  <p className="muted">
                    {hostStageState.state.phase} / {hostStageState.graph.nodes.length} node(s) /{" "}
                    {hostStageState.state.evidence_refs.length} evidence / {hostStageState.state.skill_refs.length} skills /{" "}
                    {hostStageState.state.knowledge_refs.length} knowledge
                  </p>
                  {(() => {
                    const metrics = hostStageState.state.metrics || {};
                    const metadata = hostStageState.state.metadata || {};
                    const latestTurn = String(metadata.latest_tool_loop_turn_id || "");
                    const latestNode = String(metadata.latest_tool_loop_node || "");
                    return (
                      <div className="summary-strip">
                        <span>{numberValue(metrics.tool_loop_turn_count)} tool-loop turn(s)</span>
                        <span>{numberValue(metrics.projected_tool_loop_turn_count)} coordinator projection</span>
                        <span>{numberValue(metrics.real_tool_loop_turn_count)} real worker</span>
                        <span>{hostStageState.state.checkpoint_refs.length} checkpoint</span>
                        <span>{hostStageState.state.resume_plan_refs.length} resume plan</span>
                        <span>{hostStageState.state.failure_attribution_refs.length} failure ref</span>
                        {latestNode ? <span>latest {latestNode}</span> : null}
                        {latestTurn ? <span>turn {compact(latestTurn, 18)}</span> : null}
                        {metadata.latest_tool_loop_projection ? <Badge tone="neutral">projection</Badge> : null}
                      </div>
                    );
                  })()}
                  <p className="muted">{compact(hostStageState.state.next_action, 180)}</p>
                  {hostStageState.state.pending_gate_ids.length ? (
                    <p className="muted">Pending gates: {hostStageState.state.pending_gate_ids.join(", ")}</p>
                  ) : null}
                  {hostStageState.node_tasks.length ? (
                    <div className="worker-report-grid">
                      {hostStageState.node_tasks.slice(0, 6).map((task) => (
                        <div className="worker-report" key={task.task_id}>
                          <div className="worker-report-head">
                            <strong>{compact(task.node_id, 34)}</strong>
                            <Badge tone={runtimeTaskTone(task.status)}>{task.status}</Badge>
                          </div>
                          <p className="muted">
                            {task.requires_explicit_host_runtime_start
                              ? "Start gate · "
                              : task.requires_human_gate
                                ? "Human gate · "
                                : ""}
                            {compact(task.next_action, 140)}
                          </p>
                          {task.reasoning_patterns.length || task.tool_intent_count || task.resource_read_intent_count ? (
                            <p className="muted">
                              Agent {task.reasoning_patterns.slice(0, 3).join(" + ") || "planned"} · tools{" "}
                              {task.tool_intent_count} · resources {task.resource_read_intent_count}
                            </p>
                          ) : null}
                          <button
                            className="ghost"
                            onClick={() =>
                              runAction(
                                () => loadRuntimeTaskExecutionEnvelope(task.task_id),
                                "Load Host Agent execution envelope failed",
                              )
                            }
                          >
                            Load Agent envelope
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="muted">Host proof-loop tasks are not materialized yet.</p>
                  )}
                </>
              ) : (
                <p className="muted">Select a Host run to load its framework stage state.</p>
              )}
              {lastHostStageMaterialize?.run_id === selectedHostRun.run_id ? (
                <p className="muted">
                  Last materialize: {lastHostStageMaterialize.created_task_ids.length} created /{" "}
                  {lastHostStageMaterialize.reused_task_ids.length} reused
                  {lastHostStageMaterialize.host_stage_context_file
                    ? ` · sidecar ${lastHostStageMaterialize.host_stage_context_file}`
                    : ""}
                </p>
              ) : null}
              {lastRuntimeTaskExecutionEnvelope?.host_run_id === selectedHostRun.run_id ? (
                <div className="worker-report">
                  {(() => {
                    const envelope = lastRuntimeTaskExecutionEnvelope.execution_envelope;
                    const patterns = stringArrayValue(envelope.reasoning_patterns, 5);
                    const toolIntents = objectArrayValue(envelope.tool_intents, 6);
                    const resourceReads = objectArrayValue(envelope.resource_read_plan, 4);
                    const criteria = stringArrayValue(envelope.success_criteria, 3);
                    const requirements = stringArrayValue(envelope.evidence_requirements, 3);
                    return (
                      <>
                        <div className="worker-report-head">
                          <strong>Agent execution envelope</strong>
                          <Badge tone="neutral">{String(envelope.node_id || "node")}</Badge>
                        </div>
                        <p className="muted">
                          {patterns.join(" + ") || "planned"} · tools {toolIntents.length} · resources {resourceReads.length} · ctx{" "}
                          {compact(lastRuntimeTaskExecutionEnvelope.context_fingerprint, 16)}
                        </p>
                        {toolIntents.length ? (
                          <p className="muted">
                            Tool intents:{" "}
                            {toolIntents
                              .map((tool) => `${String(tool.tool_id || "-")}${Boolean(tool.requires_human_gate) ? "(gate)" : ""}`)
                              .join(", ")}
                          </p>
                        ) : null}
                        {resourceReads.length ? (
                          <p className="muted">
                            Resource reads:{" "}
                            {resourceReads
                              .map((resource) => `${String(resource.mode || "head")}:${compact(resource.uri, 48)}`)
                              .join(", ")}
                          </p>
                        ) : null}
                        {criteria.length ? <p className="muted">Success: {criteria.map((item) => compact(item, 120)).join(" · ")}</p> : null}
                        {requirements.length ? (
                          <p className="muted">Evidence: {requirements.map((item) => compact(item, 120)).join(" · ")}</p>
                        ) : null}
                      </>
                    );
                  })()}
                </div>
              ) : null}
              {lastHostStageRun?.run_id === selectedHostRun.run_id ? (
                <div className="worker-report">
                  <div className="worker-report-head">
                    <strong>Last coordinator run</strong>
                    <Badge tone={lastHostStageRun.status === "completed" ? "ok" : lastHostStageRun.status === "failed" ? "bad" : "warn"}>
                      {lastHostStageRun.backend} / {lastHostStageRun.status}
                    </Badge>
                  </div>
                  <p className="muted">
                    {lastHostStageRun.node_executions.length} node(s) executed
                    {typeof lastHostStageRun.metrics.entrypoint === "string"
                      ? ` · entry ${lastHostStageRun.metrics.entrypoint}`
                      : ""}
                  </p>
                  {lastHostStageRun.node_executions.slice(0, 5).map((execution) => (
                    <div className="compact-list-item" key={`${execution.node_id}:${execution.task_id || execution.status}`}>
                      <p className="muted">
                        {execution.node_id}: {execution.status} · {compact(execution.summary, 180)}
                      </p>
                      <p className="muted">
                        Agent {execution.reasoning_patterns.slice(0, 3).join(" + ") || "planned"} · tools{" "}
                        {execution.tool_intent_count} · resources {execution.resource_read_intent_count}
                        {execution.reflection_required ? " · reflection" : ""}
                        {execution.judge_required ? " · judge" : ""}
                      </p>
                    </div>
                  ))}
                  {lastHostStageRun.notes.length ? <p className="muted">{compact(lastHostStageRun.notes.join(" "), 220)}</p> : null}
                </div>
              ) : null}
              <div className="button-row">
                <button onClick={() => runAction(() => loadHostRunRecovery(currentEngagementId, selectedHostRun.run_id), "Load Host stage failed")}>
                  Reload Host stage
                </button>
                <button className="primary" onClick={() => runAction(materializeSelectedHostStage, "Materialize Host stage failed")}>
                  Materialize Host proof-loop tasks
                </button>
                <button onClick={() => runAction(runSelectedHostStageCoordinator, "Run Host stage coordinator failed")}>
                  Run Host stage coordinator
                </button>
                <button
                  disabled={!selectedHostActionGateIds.length}
                  onClick={() =>
                    runAction(
                      () => runSelectedHostStageCoordinator({ approvedGateIds: selectedHostActionGateIds }),
                      "Approve Host stage gate failed",
                    )
                  }
                >
                  Approve pending gate + continue
                </button>
              </div>
            </div>
          ) : null}
          <pre className="json-view">{handoffPreview}</pre>
          <h3>Host runs</h3>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Status</th>
                  <th>Target</th>
                  <th>Inspect</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {hostRuns.length ? (
                  hostRuns.map((run) => (
                    <tr key={run.run_id} className={run.run_id === selectedHostRunId ? "row-selected" : ""}>
                      <td>{run.run_id}</td>
                      <td><Badge tone={run.status}>{run.status}</Badge></td>
                      <td>{run.handoff?.target?.host || run.handoff?.target?.ip || run.handoff?.target?.url || "-"}</td>
                      <td>
                        <button className="mini" onClick={() => setSelectedHostRunId(run.run_id)}>
                          {run.run_id === selectedHostRunId ? "Selected" : "Inspect"}
                        </button>
                      </td>
                      <td>
                        <button
                          className="mini"
                          disabled={run.status !== "prepared" || !hostModelReady}
                          onClick={() => runAction(() => startHostRun(run.run_id), "Start Host run failed")}
                        >
                          Start
                        </button>
                        <button
                          className="mini danger"
                          disabled={TERMINAL_HOST_RUN_STATUSES.has(run.status)}
                          onClick={() => runAction(() => cancelHostRun(run.run_id), "Cancel Host run failed")}
                        >
                          Cancel
                        </button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5}>No Host run prepared.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <h3>Evidence refs</h3>
          <div className="summary-strip">
            <span>{evidenceCounts.web_asset || 0} Stage 1</span>
            <span>{evidenceCounts.host_pentest || 0} Stage 2</span>
            <span>{evidenceRefs.length} total</span>
          </div>
          <div className="compact-list">
            {evidenceRefs.slice(0, 6).map((ref) => (
              <p key={ref.evidence_id}>
                <strong>{ref.evidence_id}</strong> {ref.stage}/{ref.evidence_type} on {targetLabel(ref.target_binding)}
              </p>
            ))}
            {!evidenceRefs.length && <Empty>No evidence refs yet.</Empty>}
          </div>

          <h3>Host evidence syncs</h3>
          <div className="summary-strip">
            <span>{hostEvidenceSyncs.length} sync package(s)</span>
            <span>{hostEvidenceSyncs.reduce((count, sync) => count + sync.evidence_ref_count, 0)} evidence refs</span>
            <span>{hostEvidenceSyncs.reduce((count, sync) => count + sync.artifact_count, 0)} artifacts</span>
            <span>{new Set(hostEvidenceSyncs.map((sync) => sync.run_id)).size} run(s)</span>
          </div>
          {selectedHostEvidenceSyncRecord ? (
            <div className="callout">
              <p>
                <strong>{selectedHostEvidenceSyncRecord.sync_id}</strong> / {selectedHostEvidenceSyncRecord.run_id}
                {selectedHostEvidenceSyncRecord.sync_id === latestHostEvidenceSync?.sync_id && <Badge tone="ready">latest</Badge>}
                {selectedHostEvidenceSyncRecord.sync_id === selectedHostEvidenceSyncId && <Badge tone="ok">inspecting</Badge>}
              </p>
              <p>
                Event{" "}
                {selectedHostEvidenceSyncDetail?.event.event_id
                  ? compact(selectedHostEvidenceSyncDetail.event.event_id, 26)
                  : "loading lineage"}{" "}
                / {selectedHostEvidenceSyncDetail?.event.event_type || "sync event"} /{" "}
                {selectedHostEvidenceSyncDetail ? compact(selectedHostEvidenceSyncDetail.event.created_at, 18) : "-"}
              </p>
              <p>
                Run dir {compact(selectedHostEvidenceSyncRecord.run_dir, 72)} / session{" "}
                {selectedHostEvidenceSyncRecord.session_available
                  ? compact(selectedHostEvidenceSyncRecord.session_dir || "-", 72)
                  : "missing"}
              </p>
              <p>
                Latest recap{" "}
                {compact(selectedHostEvidenceSyncRecord.latest_recap_headline || selectedHostEvidenceSyncRecord.latest_checkpoint || "-", 72)} /{" "}
                {selectedHostEvidenceSyncRecord.evidence_ref_count} evidence ref(s)
              </p>
              <p>
                Artifacts {selectedHostEvidenceSyncRecord.artifact_count} / {selectedHostEvidenceSyncRecord.raw_artifact_count} raw /{" "}
                {selectedHostEvidenceSyncRecord.support_artifact_count} support
                {Object.keys(selectedHostEvidenceArtifactCounts).length
                  ? ` / ${Object.entries(selectedHostEvidenceArtifactCounts)
                      .map(([kind, count]) => `${kind}:${count}`)
                      .join(", ")}`
                  : ""}
              </p>
              <p>{selectedHostEvidenceSyncRecord.warnings.length ? selectedHostEvidenceSyncRecord.warnings.join(" / ") : "No sync warnings."}</p>
              <div className="button-row">
                <input
                  value={hostEvidenceArtifactSearch}
                  onChange={(event) => setHostEvidenceArtifactSearch(event.target.value)}
                  placeholder="Filter artifact path, hash, tool, stream"
                  aria-label="Artifact filter"
                />
                <select
                  value={hostEvidenceArtifactScope}
                  onChange={(event) => setHostEvidenceArtifactScope(event.target.value as "all" | "raw" | "support")}
                  aria-label="Artifact scope"
                >
                  <option value="all">All artifacts</option>
                  <option value="raw">Raw only</option>
                  <option value="support">Support only</option>
                </select>
              </div>
              {selectedHostEvidenceArtifacts.length > 0 ? (
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Kind</th>
                        <th>Artifact</th>
                        <th>Type</th>
                        <th>Observed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedHostEvidenceArtifacts.slice(0, 8).map((artifact) => (
                        <tr key={`${selectedHostEvidenceSyncRecord.sync_id}-${artifact.kind}-${artifact.sequence}-${artifact.artifact_uri}`}>
                          <td>{artifact.kind}</td>
                          <td>
                            <div>{compact(artifact.artifact_uri, 64)}</div>
                            <div className="muted">
                              {artifact.artifact_hash ? compact(artifact.artifact_hash, 40) : "-"} / seq {artifact.sequence}
                            </div>
                          </td>
                          <td>
                            {artifact.evidence_type}
                            <div className="muted">
                              {artifact.tool_id || "-"}{artifact.stream ? ` / ${artifact.stream}` : ""}
                            </div>
                          </td>
                          <td>{compact(artifact.observed_at, 18)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>No artifact summaries match the current filter.</Empty>
              )}
              <h4>Sync evidence refs</h4>
              <div className="summary-strip">
                <span>{selectedHostEvidenceSyncRecord.evidence_ref_count} ref(s)</span>
                <span>{selectedHostEvidenceArtifactRefs.web_asset || 0} Stage 1</span>
                <span>{selectedHostEvidenceArtifactRefs.host_pentest || 0} Stage 2</span>
              </div>
              {selectedHostEvidenceSyncRecord.evidence_refs.length > 0 ? (
                <div className="table-shell compact-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Stage</th>
                        <th>Target</th>
                        <th>Evidence</th>
                        <th>Artifact</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedHostEvidenceSyncRecord.evidence_refs.slice(0, 6).map((ref) => (
                        <tr key={ref.evidence_id}>
                          <td>{ref.stage}</td>
                          <td>{targetLabel(ref.target_binding)}</td>
                          <td>
                            <div>{ref.evidence_type}</div>
                            <div className="muted">
                              {ref.artifact_hash ? compact(ref.artifact_hash, 38) : "-"} / confidence {ref.confidence.toFixed(2)}
                            </div>
                          </td>
                          <td>
                            <div>{compact(ref.artifact_uri, 56)}</div>
                            <div className="muted">{compact(ref.observed_at, 18)}</div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>No sync evidence refs recorded yet.</Empty>
              )}
              {selectedHostEvidenceRecovery ? (
                <>
                  <h4>Recovery capsule</h4>
                  <div className="summary-strip">
                    <span>{selectedHostEvidenceRecovery.session_index.latest_phase || selectedHostEvidenceRecovery.flow.latest_phase || "idle"}</span>
                    <span>step {selectedHostEvidenceRecovery.session_index.latest_step_index || selectedHostEvidenceRecovery.flow.latest_step_index || 0}</span>
                    <span>{selectedHostEvidenceRecovery.session_index.checkpoint_count || selectedHostEvidenceRecovery.flow.checkpoint_count || 0} checkpoint(s)</span>
                    <span>{selectedHostEvidenceRecovery.session_index.resume_ready ? "resume ready" : "not ready"}</span>
                    <span>{selectedHostEvidenceRecovery.session_index.source_run_id ? `fork ${compact(selectedHostEvidenceRecovery.session_index.source_run_id, 18)}` : "no fork"}</span>
                  </div>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>Checkpoint</th>
                          <th>Phase / step</th>
                          <th>Pending</th>
                          <th>Created</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedHostEvidenceRecovery.checkpoint_summaries.length ? (
                          selectedHostEvidenceRecovery.checkpoint_summaries.slice(-4).map((checkpoint) => (
                            <tr key={`${selectedHostEvidenceRecovery.run_id}-${checkpoint.checkpoint_id}`}>
                              <td>
                                <strong>{checkpoint.checkpoint_id}</strong>
                                {checkpoint.is_latest && <Badge tone="ready">latest</Badge>}
                              </td>
                              <td>
                                {checkpoint.phase || "-"} / step {checkpoint.step_index}
                                <div className="muted">{checkpoint.event || "checkpoint"}</div>
                              </td>
                              <td>{checkpoint.pending_actions.join(", ") || "-"}</td>
                              <td>{compact(checkpoint.created_at, 18)}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={4}>No checkpoint trail recorded yet.</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                  <div className="table-shell compact-table">
                    <table>
                      <thead>
                        <tr>
                          <th>Timestamp</th>
                          <th>Event</th>
                          <th>Summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedHostEvidenceRecovery.transcript_tail.length ? (
                          selectedHostEvidenceRecovery.transcript_tail.slice(-6).map((entry) => (
                            <tr key={`${selectedHostEvidenceRecovery.run_id}-${entry.timestamp}-${entry.event_type}-${entry.summary}`}>
                              <td>{compact(entry.timestamp, 18)}</td>
                              <td>
                                {entry.event_type}
                                <div className="muted">
                                  {entry.phase || "-"} / step {entry.step_index ?? "-"}
                                </div>
                              </td>
                              <td>{compact(entry.summary, 96)}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan={3}>No transcript tail available.</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : (
                <Empty>Recovery capsule not loaded yet.</Empty>
              )}
            </div>
          ) : (
            <Empty>No Host evidence syncs yet.</Empty>
          )}
          <p className="muted">
            {selectedHostRunId
              ? `Filtered to run ${selectedHostRunId}. Inspect another Host run to switch the view.`
              : "Showing all synced Host evidence packages, newest first."}
          </p>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Sync</th>
                  <th>Run / synced</th>
                  <th>Refs</th>
                  <th>Artifacts</th>
                  <th>Snapshot</th>
                  <th>Recap / warnings</th>
                </tr>
              </thead>
              <tbody>
                {hostEvidenceSyncsForSelectedRun.map((sync) => (
                  <tr key={sync.sync_id} className={sync.sync_id === selectedHostEvidenceSync?.sync_id ? "row-selected" : ""}>
                    <td>
                      <strong>{sync.sync_id}</strong>
                      {sync.run_id === selectedHostRunId && <Badge tone="ready">selected run</Badge>}
                      {sync.sync_id === selectedHostEvidenceSyncId && <Badge tone="ok">inspecting</Badge>}
                      <div>
                        <button className="mini" onClick={() => setSelectedHostEvidenceSyncId(sync.sync_id)}>
                          Inspect
                        </button>
                      </div>
                    </td>
                    <td>
                      {sync.run_id}
                      <div className="muted">{compact(sync.synced_at, 18)}</div>
                    </td>
                    <td>{sync.evidence_ref_count}</td>
                    <td>
                      {sync.artifact_count}
                      <div className="muted">{sync.raw_artifact_count} raw / {sync.support_artifact_count} support</div>
                    </td>
                    <td>
                      <Badge tone={sync.snapshot_ok ? "ok" : "warn"}>{sync.snapshot_ok ? "snapshot ok" : "snapshot warn"}</Badge>
                    </td>
                    <td>
                      <div>{compact(sync.latest_recap_headline || sync.latest_checkpoint || "-", 48)}</div>
                      <div className="muted">{sync.warnings.length ? sync.warnings.join(" / ") : "No warnings."}</div>
                    </td>
                  </tr>
                ))}
                {!hostEvidenceSyncsForSelectedRun.length && (
                  <tr>
                    <td colSpan={6}>No Host evidence syncs recorded yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title="Run Recovery" eyebrow="Checkpoint and fork view" span="span-6">
          {hostRunRecovery ? (
            <>
              <div className="summary-strip">
                <span>{hostRunRecovery.session_index.latest_phase || hostRunRecovery.flow.latest_phase || "idle"}</span>
                <span>step {hostRunRecovery.session_index.latest_step_index || hostRunRecovery.flow.latest_step_index || 0}</span>
                <span>{hostRunRecovery.session_index.checkpoint_count || hostRunRecovery.flow.checkpoint_count || 0} checkpoint(s)</span>
                <span>{hostRunRecovery.flow.resume_count || 0} resume(s)</span>
                <span>{hostRunRecovery.session_index.resume_ready ? "resume ready" : "not ready"}</span>
                <span>{hostRunRecovery.session_index.source_run_id ? `fork ${compact(hostRunRecovery.session_index.source_run_id, 18)}` : "no fork"}</span>
              </div>
              <div className="callout">
                <p>
                  <strong>{hostRunRecovery.host_run.run_id}</strong> · {hostRunTargetLabel(hostRunRecovery.host_run)}
                </p>
                <p>
                  Model {hostRunRecovery.session_index.llm_provider || "-"} / {hostRunRecovery.session_index.llm_model || "-"} ·{" "}
                  {hostRunRecovery.session_index.last_control_action || "no control action"}{" "}
                  {hostRunRecovery.session_index.last_control_reason ? ` · ${hostRunRecovery.session_index.last_control_reason}` : ""}
                </p>
                <p>
                  LLM usage {tokenText(hostRunRecovery.llm_usage?.totals?.total_tokens)} tokens ·{" "}
                  <Badge tone={llmBudgetTone(String(hostRunRecovery.llm_usage?.budget?.status || ""))}>
                    {String(hostRunRecovery.llm_usage?.budget?.status || "untracked")}
                  </Badge>{" "}
                  remaining {tokenText(hostRunRecovery.llm_usage?.budget?.remaining_tokens)} / limit{" "}
                  {tokenText(hostRunRecovery.llm_usage?.budget?.limit_tokens)}
                </p>
                <p>
                  Route {llmRouteLabel(hostRunRecovery.llm_usage?.last_route)}
                  {hostRunRecovery.llm_usage?.last_route?.fallback_used ? " · fallback used" : ""}
                  {hostRunRecovery.llm_usage?.last_route?.failure_count
                    ? ` · ${hostRunRecovery.llm_usage.last_route.failure_count} failed route(s)`
                    : ""}
                </p>
                <p>
                  Tool Runtime{" "}
                  {hostRunRecovery.tool_runtime_manifest?.available ? (
                    <>
                      {compact(hostRunRecovery.tool_runtime_manifest.runtime_model || "native", 36)}
                      {" · "}native {hostRunRecovery.tool_runtime_manifest.registered_native_tool_count}
                      {" / missing "}
                      {hostRunRecovery.tool_runtime_manifest.missing_native_tool_count}
                      {" / external MCP "}
                      {hostRunRecovery.tool_runtime_manifest.external_mcp_tool_count}
                    </>
                  ) : (
                    "manifest pending"
                  )}
                </p>
                {hostRunRecovery.tool_runtime_manifest?.top_native_tools?.length ? (
                  <p>
                    Native tools{" "}
                    {hostRunRecovery.tool_runtime_manifest.top_native_tools.slice(0, 5).map((tool) => (
                      <span className="badge" key={tool}>
                        {compact(tool, 24)}
                      </span>
                    ))}
                  </p>
                ) : null}
                {hostRunRecovery.tool_runtime_manifest?.warnings?.length ? (
                  <p className="muted">
                    Tool warnings: {hostRunRecovery.tool_runtime_manifest.warnings.slice(0, 2).join(" / ")}
                  </p>
                ) : null}
                <p>
                  Snapshot {hostRunRecovery.snapshot_check?.ok ? "ok" : "pending"}
                  {hostRunRecovery.snapshot_check?.reason ? ` · ${hostRunRecovery.snapshot_check.reason}` : ""}
                  {hostRunRecovery.latest_recap ? ` · recap ${compact(latestRecapHeadline(hostRunRecovery), 48) || "available"}` : ""}
                </p>
                <p>
                  Skills {hostRunRecovery.session_index.recommended_skills.length} recommended /{" "}
                  {hostRunRecovery.session_index.loaded_skills.length} loaded
                  {hostRunRecovery.session_index.loaded_skills.length
                    ? ` · ${memoryNames(hostRunRecovery.session_index.loaded_skills.slice(0, 2))}`
                    : ""}
                </p>
                <p>
                  Knowledge {hostRunRecovery.session_index.recommended_knowledge.length} recommended /{" "}
                  {hostRunRecovery.session_index.loaded_knowledge.length} loaded
                  {hostRunRecovery.session_index.loaded_knowledge.length
                    ? ` · ${memoryNames(hostRunRecovery.session_index.loaded_knowledge.slice(0, 2))}`
                    : ""}
                </p>
                <div className="button-row">
                  <input
                    value={recoveryCheckpointInput}
                    onChange={(event) => setRecoveryCheckpointInput(event.target.value)}
                    placeholder="latest or checkpoint-0001"
                    aria-label="Checkpoint"
                  />
                  <button className="primary" onClick={() => runAction(prepareResumeHostRun, "Prepare resume failed")}>
                    Prepare resume
                  </button>
                  <button
                    onClick={() => runAction(syncHostRunEvidence, "Sync Host evidence failed")}
                    disabled={!selectedHostRun?.log_artifact_uri}
                  >
                    Sync evidence
                  </button>
                  <button
                    className="danger"
                    onClick={() =>
                      selectedHostRunId && runAction(() => cancelHostRun(selectedHostRunId), "Cancel Host run failed")
                    }
                    disabled={!selectedHostRun || TERMINAL_HOST_RUN_STATUSES.has(selectedHostRun.status)}
                  >
                    Cancel run
                  </button>
                </div>
                <p className="muted">Use "latest" to resume from the most recent checkpoint, or pick one from the trail below.</p>
              </div>

              <h3>LLM budget and routes</h3>
              <div className="compact-list">
                {hostRunRecovery.llm_usage?.routes?.length ? (
                  hostRunRecovery.llm_usage.routes.slice(-3).reverse().map((route, index) => (
                    <p key={`${String(route.timestamp || index)}-${String(route.label || "route")}`}>
                      <strong>{llmRouteLabel(route)}</strong>
                      <span>
                        {String(route.source || "runtime")} · step {String(route.step_index ?? "?")} ·{" "}
                        {route.fallback_used ? "fallback" : "primary"}
                      </span>
                    </p>
                  ))
                ) : (
                  <Empty>No LLM route telemetry yet.</Empty>
                )}
                {hostRunRecovery.llm_usage?.budget_events?.length ? (
                  <p className="muted">
                    Latest budget event:{" "}
                    {compact(
                      String(
                        hostRunRecovery.llm_usage.budget_events[hostRunRecovery.llm_usage.budget_events.length - 1]?.reason ||
                          hostRunRecovery.llm_usage.budget_events[hostRunRecovery.llm_usage.budget_events.length - 1]?.type ||
                          "",
                      ),
                      160,
                    )}
                  </p>
                ) : null}
              </div>

              <h3>Checkpoint trail</h3>
              <div className="table-shell compact-table">
                <table>
                  <thead>
                    <tr>
                      <th>Checkpoint</th>
                      <th>Phase / step</th>
                      <th>Pending</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hostRunRecovery.checkpoint_summaries.length ? (
                      hostRunRecovery.checkpoint_summaries.slice(-6).map((checkpoint) => (
                        <tr key={checkpoint.checkpoint_id} className={checkpoint.is_latest ? "row-selected" : ""}>
                          <td>
                            <strong>{checkpoint.checkpoint_id}</strong>
                            {checkpoint.is_latest && <Badge tone="ready">latest</Badge>}
                            <div>
                              <button className="mini" onClick={() => setRecoveryCheckpointInput(checkpoint.checkpoint_id)}>
                                Use
                              </button>
                            </div>
                          </td>
                          <td>
                            {checkpoint.phase || "-"} / step {checkpoint.step_index}
                            <div className="muted">{checkpoint.event || "checkpoint"}</div>
                          </td>
                          <td>{checkpoint.pending_actions.join(", ") || "-"}</td>
                          <td>{compact(checkpoint.created_at, 18)}</td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={4}>No checkpoints captured yet.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <h3>Transcript tail</h3>
              <div className="compact-list">
                {hostRunRecovery.transcript_tail.length ? (
                  hostRunRecovery.transcript_tail.slice(-6).reverse().map((entry) => (
                    <p key={`${entry.timestamp}-${entry.event_type}`}>
                      <strong>{entry.event_type}</strong> {entry.phase || "phase?"} / step {entry.step_index ?? "?"}
                      <span>{compact(entry.summary, 132)}</span>
                    </p>
                  ))
                ) : (
                  <Empty>No transcript tail yet.</Empty>
                )}
              </div>
            </>
          ) : (
            <Empty>{recoveryNotice}</Empty>
          )}
        </Panel>

        <Panel title={t("report.title")} eyebrow={t("report.eyebrow")} span="span-8">
          {report ? (
            <>
              <div className="summary-strip">
                <span>{report.report_id}</span>
                <span>{t("report.source")} {compact(report.source_sha256, 16)}</span>
                <span>{t("report.markdown")} {compact(report.markdown_sha256, 16)}</span>
                <span>{t("agent.responseLanguage")}: {report.response_language || responseLanguage}</span>
              </div>
              <pre className="report-view">{report.markdown}</pre>
            </>
          ) : (
            <Empty>{t("report.empty")}</Empty>
          )}
        </Panel>

        <Panel title={t("audit.title")} eyebrow={t("audit.eyebrow")} span="span-4">
          <div className="summary-strip">
            <span>{t("audit.shown", { shown: events.length, total: eventFeedStatus.totalEventCount || events.length })}</span>
            <span>{t("audit.new", { count: eventFeedStatus.lastNewEventCount })}</span>
            <Badge tone={liveEventsEnabled && !eventFeedStatus.error ? "ok" : eventFeedStatus.error ? "danger" : "neutral"}>
              {liveEventsEnabled ? t("audit.live") : t("audit.paused")}
            </Badge>
            <Badge
              tone={
                eventFeedTransport !== "poll" && eventStreamConnected
                  ? "ok"
                  : eventFeedTransport !== "poll"
                    ? "warn"
                    : "neutral"
              }
            >
              {eventFeedTransport === "websocket"
                ? eventStreamConnected
                  ? "ws connected"
                  : "websocket"
                : eventFeedTransport === "sse"
                  ? eventStreamConnected
                    ? "sse connected"
                    : "sse"
                  : "poll"}
            </Badge>
            {eventFeedStatus.hasMore ? <Badge tone="warn">{t("audit.more")}</Badge> : null}
            {!eventFeedStatus.cursorFound ? <Badge tone="warn">{t("audit.cursorReset")}</Badge> : null}
          </div>
          <div className="button-row">
            <label className="checkbox-line">
              <input
                type="checkbox"
                checked={liveEventsEnabled}
                onChange={(event) => setLiveEventsEnabled(event.target.checked)}
              />
              {t("audit.liveEvents")}
            </label>
            <select
              value={eventFeedTransport}
              onChange={(event) => setEventFeedTransport(event.target.value as "websocket" | "sse" | "poll")}
              aria-label="Event feed transport"
            >
              <option value="websocket">WebSocket stream</option>
              <option value="sse">SSE stream</option>
              <option value="poll">Poll fallback</option>
            </select>
            <button onClick={() => runAction(() => pollEngagementEvents(), t("error.eventPoll"))} disabled={!currentEngagementId}>
              {t("audit.pollNow")}
            </button>
          </div>
          <p className="muted">
            Cursor {compact(eventCursor, 24) || "-"}
            {eventFeedStatus.lastPollAt ? ` · ${t("audit.lastUpdate")} ${new Date(eventFeedStatus.lastPollAt).toLocaleTimeString()}` : ""}
            {eventFeedStatus.error ? ` · ${eventFeedStatus.error}` : ""}
          </p>
          <ol className="event-list">
            {events.slice(-12).reverse().map((event) => (
              <li key={event.event_id}>
                <strong>{event.event_type}</strong>
                <span>{event.actor}</span>
                <code>{event.event_id}</code>
              </li>
            ))}
          </ol>
          {!events.length && <Empty>{t("audit.noEvents")}</Empty>}
        </Panel>
      </main>
    </div>
  );
}

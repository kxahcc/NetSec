import { PRODUCT_WORKSPACES, WORKSPACE_ID_BY_PATH, type WorkspaceId } from "./product/workspaces";
import { formatCount } from "./product/number-format";
import type {
  AgentActionCandidate,
  AgentEvent,
  AgentRuntimeSession,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  Asset,
  EvidenceReference,
  HostEvidenceArtifactSummary,
  HostRunRecoveryResponse,
  HostRunRecord,
  LayeredQuotas,
  MCPConnectorStatus,
  MCPToolSchemaStatus,
  ModelAgentRole,
  ModelProviderRoute,
  RoleModelProviderStatus,
} from "./types";

export const STORAGE_KEY = "netsec.v2.currentEngagementId";
export const CONVERSATION_STORAGE_KEY = "netsec.v2.currentConversationId";
export const RUNTIME_SESSION_STORAGE_KEY = "netsec.v2.currentRuntimeSessionId";
export const BLANK_CONVERSATION_INTENT_STORAGE_KEY = "netsec.v2.blankConversationIntent";
export const RISK_MODES = ["safe_mode", "manual_review", "open_mode"];
export const CLAIM_LEVELS = ["none", "candidate", "attempted", "vulnerability", "rce", "command_primitive", "l4", "l5"];
export const KNOWLEDGE_STATUSES = ["active", "draft", "disabled", "deprecated", "rejected"];
export const SKILL_STATUSES = ["approved", "draft", "deprecated", "rejected"];
export const SKILL_SUCCESS_LEVELS = ["stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"];
export const MCP_AGENT_ROLES = ["supervisor", "web_asset_intelligence", "host_pentest"];
export const MCP_APPROVAL_STATUSES = ["pending", "approved", "rejected"];
export const MODEL_AGENT_ROLES: ModelAgentRole[] = [
  "supervisor",
  "web_asset_intelligence",
  "host_pentest",
  "knowledge",
  "skill_distiller",
  "skill_reviewer",
  "evidence_judge",
];

export const RUNTIME_WORKER_KINDS = [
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
  "skill_reviewer",
  "evidence_judge",
];

export const RUNTIME_TASK_STATUSES = [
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

export const TERMINAL_HOST_RUN_STATUSES = new Set(["succeeded", "failed", "cancelled"]);

export const WORKSPACE_META = Object.fromEntries(PRODUCT_WORKSPACES.map((workspace) => [workspace.id, workspace])) as Record<WorkspaceId, (typeof PRODUCT_WORKSPACES)[number]>;

export const WORKSPACE_ITEMS = PRODUCT_WORKSPACES.filter((workspace) =>
  ["cockpit", "runtime", "assets", "host", "deeptest", "reports", "knowledge", "skills", "scope"].includes(workspace.id),
);

export const WORKSPACE_STORAGE_KEY = "netsec.v2.activeWorkspace";
export const APP_ENTRY_PATH = normalizeAppEntryPath(import.meta.env.BASE_URL || "/");

export function readStoredWorkspace(): WorkspaceId {
  if (typeof window === "undefined") {
    return "cockpit";
  }
  const requested = new URLSearchParams(window.location.search).get("workspace");
  if (isWorkspaceId(requested)) {
    return requested as WorkspaceId;
  }
  const normalizedPath = stripAppEntryPath(window.location.pathname).replace(/\/+$/, "") || "/";
  const pathAliases: Record<string, WorkspaceId> = {
    "/runtime": "runtime",
    "/task-center": "runtime",
    "/validation": "settings",
    "/scope": "scope",
    "/report": "reports",
    "/settings/model": "settings",
    "/settings/validation": "settings",
  };
  const pathWorkspace = WORKSPACE_ID_BY_PATH.get(normalizedPath) || pathAliases[normalizedPath];
  if (pathWorkspace && isWorkspaceId(pathWorkspace)) {
    return pathWorkspace as WorkspaceId;
  }
  const stored = window.localStorage.getItem(WORKSPACE_STORAGE_KEY);
  return isWorkspaceId(stored) ? (stored as WorkspaceId) : "cockpit";
}

export function normalizeAppEntryPath(baseUrl: string): string {
  const normalized = `/${String(baseUrl || "/").replace(/^\/+/, "").replace(/\/+$/, "")}`;
  return normalized === "/" ? "/" : `${normalized}/`;
}

export function stripAppEntryPath(pathname: string): string {
  if (APP_ENTRY_PATH === "/") {
    return pathname || "/";
  }
  const base = APP_ENTRY_PATH.replace(/\/+$/, "");
  if (pathname === base || pathname === `${base}/`) {
    return "/";
  }
  if (pathname.startsWith(`${base}/`)) {
    return pathname.slice(base.length) || "/";
  }
  return pathname || "/";
}

export function isWorkspaceId(value: string | null): value is WorkspaceId {
  return Boolean(value && WORKSPACE_META[value as WorkspaceId]);
}

export function isDirectHostAsset(asset: Asset): boolean {
  return asset.asset_type === "ip" || asset.asset_type === "service";
}

export const ROLE_LABELS: Record<ModelAgentRole, string> = {
  supervisor: "Supervisor",
  web_asset_intelligence: "Web Asset Agent",
  host_pentest: "Host Pentest Agent",
  knowledge: "Knowledge",
  skill_distiller: "Skill Distiller",
  skill_reviewer: "Skill Reviewer",
  evidence_judge: "Evidence Judge",
  report_writer: "Report Writer",
};

export const QUOTA_KEYS: Array<keyof LayeredQuotas> = [
  "passive_candidates",
  "dns_verification",
  "http_probe",
  "port_scan",
  "deep_test_targets",
];

export const QUOTA_LABEL_KEYS: Record<keyof LayeredQuotas, string> = {
  passive_candidates: "scope.quota.passiveCandidates",
  dns_verification: "scope.quota.dnsVerification",
  http_probe: "scope.quota.httpProbes",
  port_scan: "scope.quota.portScans",
  deep_test_targets: "scope.quota.deepTestTargets",
};

export const DEFAULT_QUOTAS: LayeredQuotas = {
  passive_candidates: 10000,
  dns_verification: 5000,
  http_probe: 500,
  port_scan: 100,
  deep_test_targets: 5,
};
export const DEFAULT_QUOTA_REASON_ZH = "用户复核后调整当前任务配额。";
export const DEFAULT_QUOTA_REASON_EN = "Adjust active runtime quotas after operator review.";

export function readStoredEngagementId(): string {
  if (typeof window === "undefined") {
    return "";
  }
  return window.localStorage.getItem(STORAGE_KEY) || "";
}

export function readStoredConversationId(): string {
  if (typeof window === "undefined") {
    return "";
  }
  return window.localStorage.getItem(CONVERSATION_STORAGE_KEY) || "";
}

export function readStoredRuntimeSessionId(): string {
  if (typeof window === "undefined") {
    return "";
  }
  // The Cockpit binding is part of "where the operator was": without it a
  // reload re-opened the newest session instead of the one being watched.
  return window.localStorage.getItem(RUNTIME_SESSION_STORAGE_KEY) || "";
}

export function readStoredBlankConversationIntent(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  return window.localStorage.getItem(BLANK_CONVERSATION_INTENT_STORAGE_KEY) === "true";
}

export function writeStoredBlankConversationIntent(value: boolean): void {
  if (typeof window === "undefined") {
    return;
  }
  if (value) {
    window.localStorage.setItem(BLANK_CONVERSATION_INTENT_STORAGE_KEY, "true");
  } else {
    window.localStorage.removeItem(BLANK_CONVERSATION_INTENT_STORAGE_KEY);
  }
}

export function csv(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export function splitListText(value: string): string[] {
  return value
    .split(/[\n,;]+/g)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function numberValue(value: unknown, fallback = 0): number {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  }
  return fallback;
}

export function tokenText(value: unknown): string {
  const number = numberValue(value, -1);
  return number >= 0 ? formatCount(number) : "-";
}

export function blankToNull(value: string): string | null {
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

export function optionalInt(value: string): number | null {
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

export function quotaFormFrom(quotas: LayeredQuotas): Record<keyof LayeredQuotas, string> {
  return Object.fromEntries(QUOTA_KEYS.map((key) => [key, String(quotas[key] ?? 0)])) as Record<keyof LayeredQuotas, string>;
}

export function quotaPayloadFrom(form: Record<keyof LayeredQuotas, string>): LayeredQuotas {
  return Object.fromEntries(QUOTA_KEYS.map((key) => [key, optionalInt(form[key]) ?? 0])) as unknown as LayeredQuotas;
}

export function optionalFloat(value: string): number | null {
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

export function parseFallbackRoutes(value: string): ModelProviderRoute[] {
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

export function parseStringArrayJson(value: string, label: string): string[] {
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

export function parseJsonObject(value: string, label: string): Record<string, unknown> {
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

export function exampleArgumentsFromJsonSchema(schema: Record<string, unknown>): string {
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

export function parseNumberRecord(value: string): Record<string, number> {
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
export function parseScalarRecord(value: string): Record<string, number | string | boolean> {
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

export function targetLabel(binding: Record<string, string | number | null> = {}): string {
  return String(binding.url || binding.domain || binding.ip || binding.service || binding.run_id || "-");
}

export function hostRunTargetLabel(run?: HostRunRecord | null): string {
  const target = run?.handoff?.target;
  return String(target?.host || target?.ip || target?.url || target?.service || target?.asset_id || "-");
}

export function memoryNames(rows: Array<Record<string, unknown>> = []): string {
  return rows
    .map((row) => String(row.name || row.skill_name || row.source_id || row.title || ""))
    .filter(Boolean)
    .join(", ");
}

export function objectValue(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

export function parseStreamJson(value: unknown): Record<string, unknown> | null {
  try {
    return objectValue(JSON.parse(String(value || "{}")));
  } catch {
    return null;
  }
}

export function stringArrayValue(value: unknown, limit = 8): string[] {
  return Array.isArray(value) ? value.map((item) => String(item)).filter(Boolean).slice(0, limit) : [];
}

export function objectArrayValue(value: unknown, limit = 8): Array<Record<string, unknown>> {
  return Array.isArray(value)
    ? value.filter((item): item is Record<string, unknown> => Boolean(objectValue(item))).slice(0, limit)
    : [];
}

export function latestRecapHeadline(recovery: HostRunRecoveryResponse | null): string {
  const latest = objectValue(recovery?.latest_recap);
  const recap = objectValue(latest?.recap);
  return String(recap?.headline || latest?.headline || "");
}

export function evidenceStageCounts(rows: EvidenceReference[]): Record<string, number> {
  return rows.reduce<Record<string, number>>((counts, row) => {
    const stage = String(row.stage || "unknown");
    counts[stage] = (counts[stage] || 0) + 1;
    return counts;
  }, {});
}

export function mergeEvents(existing: AgentEvent[], incoming: AgentEvent[]): AgentEvent[] {
  const byId = new Map<string, AgentEvent>();
  for (const event of [...existing, ...incoming]) {
    byId.set(event.event_id, event);
  }
  return [...byId.values()].sort((left, right) => {
    const byTime = new Date(left.created_at).getTime() - new Date(right.created_at).getTime();
    return byTime || left.event_id.localeCompare(right.event_id);
  });
}

export function artifactKindCounts(rows: HostEvidenceArtifactSummary[] = []): Record<string, number> {
  return rows.reduce<Record<string, number>>((counts, row) => {
    const kind = String(row.kind || "artifact");
    counts[kind] = (counts[kind] || 0) + 1;
    return counts;
  }, {});
}

export function llmBudgetTone(status?: string): string {
  if (status === "within_budget" || status === "unbounded") return "ok";
  if (status === "near_limit") return "warn";
  if (status === "exhausted") return "danger";
  return "neutral";
}

export function llmRouteLabel(route?: Record<string, unknown> | null): string {
  if (!route) return "-";
  const provider = String(route.provider || "");
  const backend = String(route.backend || "");
  const model = String(route.model || "");
  const label = String(route.label || "");
  if (provider || model) {
    return `${label || "route"}: ${backend ? `${backend} · ` : ""}${provider}/${model}`;
  }
  return label && label !== "route" ? label : "-";
}

export function readinessTone(status?: string): string {
  if (status === "ok") return "ok";
  if (status === "blocked") return "danger";
  if (status === "warn" || status === "pending") return "warn";
  return "neutral";
}

export function roleProfileTone(profile?: RoleModelProviderStatus | null): string {
  if (!profile) return "neutral";
  if (profile.configured) return "ok";
  if (profile.fallback_configured_count > 0) return "warn";
  return "danger";
}

export function mcpConnectorTone(connector?: MCPConnectorStatus | null): string {
  if (!connector) return "neutral";
  if (connector.availability === "configured") return "ok";
  if (connector.availability === "invalid") return "danger";
  if (connector.enabled) return "warn";
  return "neutral";
}

export function mcpToolSchemaTone(schema?: MCPToolSchemaStatus | null): string {
  if (!schema) return "neutral";
  if (schema.availability === "available_with_server") return "ok";
  if (schema.availability === "blocked_by_server") return "danger";
  return "neutral";
}

export function mcpProbeTone(status?: string): string {
  if (status === "ok") return "ok";
  if (status === "blocked") return "danger";
  if (status === "failed") return "warn";
  if (status === "catalog_updated" || status === "catalog_unchanged") return "ok";
  if (status === "new" || status === "existing_changed") return "warn";
  if (status === "invalid") return "danger";
  return "neutral";
}

export function mcpExternalCallTone(status?: string): string {
  if (status === "called") return "ok";
  if (status === "dry_run") return "ready";
  if (status === "blocked") return "danger";
  if (status === "failed") return "warn";
  return "neutral";
}

export function conformanceTone(status?: string): string {
  if (status === "aligned" || status === "met") return "ok";
  if (status === "partially_aligned" || status === "partial" || status === "needs_runtime_validation") return "warn";
  if (status === "at_risk" || status === "missing") return "danger";
  return "neutral";
}

export function hostActionCheckpoint(action: AgentActionCandidate): string {
  const checkpoint = action.suggested_profile_updates?.["host_resume.checkpoint"];
  return typeof checkpoint === "string" && checkpoint.trim() ? checkpoint : "latest";
}

export function runtimeActionTaskId(action: AgentActionCandidate): string {
  const taskId = action.suggested_profile_updates?.["runtime.task_id"];
  return typeof taskId === "string" && taskId.trim() ? taskId : "";
}

export function runtimeTaskSummary(task?: AgentRuntimeTask | null): string {
  if (!task) {
    return "";
  }
  const metadata = objectValue(task.metadata);
  return String(metadata?.last_summary || metadata?.summary || "");
}

export function preferredRuntimeSession(snapshot?: AgentRuntimeSnapshot | null, selectedTaskId = ""): AgentRuntimeSession | null {
  const sessions = snapshot?.sessions || [];
  if (!sessions.length) {
    return null;
  }
  const selectedTask = selectedTaskId ? snapshot?.tasks?.find((task) => task.task_id === selectedTaskId) || null : null;
  if (selectedTask?.session_id) {
    const selectedSession = sessions.find((session) => session.session_id === selectedTask.session_id);
    if (selectedSession) {
      return selectedSession;
    }
  }
  const supervisor = sessions.find((session) => session.agent_role === "supervisor");
  if (supervisor) {
    return supervisor;
  }
  const currentTask = snapshot?.current_task_id
    ? snapshot.tasks.find((task) => task.task_id === snapshot.current_task_id) || null
    : null;
  if (currentTask?.session_id) {
    const currentSession = sessions.find((session) => session.session_id === currentTask.session_id);
    if (currentSession) {
      return currentSession;
    }
  }
  return sessions.find((session) => ["active", "paused", "planned"].includes(session.status)) || sessions[0] || null;
}

const RUNTIME_FOCUS_STATUS_RANK: Record<string, number> = {
  waiting_user: 0,
  awaiting_user: 0,
  blocked: 1,
  deferred: 1,
  failed: 1,
  running: 2,
  leased: 2,
  completed: 3,
  succeeded: 3,
  ready: 4,
  queued: 4,
  planned: 5,
  active: 5,
  cancelled: 6,
  canceled: 6,
};

export function preferredRuntimeTaskId(
  snapshot?: AgentRuntimeSnapshot | null,
  selectedTaskId = "",
  sessionId = "",
): string {
  if (!snapshot?.tasks?.length) {
    return "";
  }
  const selected = selectedTaskId
    ? snapshot.tasks.find((task) => task.task_id === selectedTaskId) || null
    : null;
  const session = sessionId
    ? snapshot.sessions.find((item) => item.session_id === sessionId) || null
    : preferredRuntimeSession(snapshot, selectedTaskId);
  const allSessionTasks = session
    ? snapshot.tasks.filter((task) => task.session_id === session.session_id)
    : snapshot.tasks;
  if (!allSessionTasks.length) {
    return selected?.task_id || snapshot.current_task_id || snapshot.tasks[0]?.task_id || "";
  }
  const productTasks = allSessionTasks.filter((task) => task.metadata?.source !== "derived_projection");
  const sessionTasks = productTasks.length ? productTasks : (session?.agent_role === "supervisor" ? snapshot.tasks.filter((task) => task.metadata?.source !== "derived_projection") : allSessionTasks);
  const selectedProductTask = selected && sessionTasks.some((task) => task.task_id === selected.task_id) ? selected : null;
  const selectedSuccessor = selectedProductTask
    ? [...sessionTasks]
        .filter((task) => task.source_task_id === selectedProductTask.task_id)
        .sort((left, right) => right.attempt - left.attempt || right.updated_at.localeCompare(left.updated_at))[0]
    : null;
  if (selectedSuccessor) {
    return selectedSuccessor.task_id;
  }
  const supersededTaskIds = new Set(
    sessionTasks.map((task) => task.source_task_id || "").filter(Boolean),
  );
  const selectedRank = selectedProductTask ? (RUNTIME_FOCUS_STATUS_RANK[selectedProductTask.status] ?? 4) : Number.POSITIVE_INFINITY;
  if (selectedProductTask && selectedProductTask.session_id === session?.session_id && selectedRank < 5 && !supersededTaskIds.has(selectedProductTask.task_id)) {
    const strongerCandidate = sessionTasks.some(
      (task) => !supersededTaskIds.has(task.task_id) && (RUNTIME_FOCUS_STATUS_RANK[task.status] ?? 4) < selectedRank,
    );
    if (!strongerCandidate) {
      return selectedProductTask.task_id;
    }
  }
  return [...sessionTasks]
    .sort((left, right) => {
      const supersededDelta = Number(supersededTaskIds.has(left.task_id)) - Number(supersededTaskIds.has(right.task_id));
      if (supersededDelta) return supersededDelta;
      const statusDelta = (RUNTIME_FOCUS_STATUS_RANK[left.status] ?? 4) - (RUNTIME_FOCUS_STATUS_RANK[right.status] ?? 4);
      if (statusDelta) return statusDelta;
      const leftNode = String(left.metadata?.host_stage_node || "");
      const rightNode = String(right.metadata?.host_stage_node || "");
      if (Boolean(leftNode) !== Boolean(rightNode)) return leftNode ? -1 : 1;
      return right.priority - left.priority || right.updated_at.localeCompare(left.updated_at);
    })[0]?.task_id || session?.root_task_id || snapshot.current_task_id || snapshot.tasks[0]?.task_id || "";
}

export interface HostStageProgressSummary {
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

export function hostStageProgressSummary(value: unknown): HostStageProgressSummary | null {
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

export function json(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

export function summarizeHandoffPackage(value: unknown, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const payload = value as {
    handoffs?: Array<{ target?: { host?: string | null; ip?: string | null; url?: string | null; asset_id?: string | null }; skill_refs?: string[] }>;
    host_runs?: Array<{ run_id?: string; target_host?: string | null; target_ip?: string | null; target_url?: string | null; status?: string }>;
    execution_plans?: Array<{ run_id?: string; graph_entrypoint?: string; execution_backend?: string }>;
    model_provider?: { provider?: string; model?: string };
  };
  const handoffs = payload.handoffs || [];
  const hostRuns = payload.host_runs || [];
  const executionPlans = payload.execution_plans || [];
  const targets = handoffs
    .map((handoff) => handoff.target?.url || handoff.target?.host || handoff.target?.ip || handoff.target?.asset_id || "")
    .filter(Boolean);
  const runTargets = hostRuns
    .map((run) => run.target_url || run.target_host || run.target_ip || run.run_id || "")
    .filter(Boolean);
  const skillRefs = Array.from(new Set(handoffs.flatMap((handoff) => handoff.skill_refs || [])));
  const lines = [
    `## ${hostRuns.length ? L("generated.hostRunCreated") : L("generated.hostHandoffPreview")}`,
    "",
    `- ${L("generated.targets")}: ${(targets.length ? targets : runTargets).slice(0, 6).join(", ") || "-"}`,
    `- ${L("generated.handoffs")}: ${handoffs.length}`,
    `- ${L("generated.hostRuns")}: ${hostRuns.length || L("generated.notCreatedYet")}`,
    `- ${L("generated.executionBackend")}: ${executionPlans[0]?.execution_backend || "langgraph_agent_worker"}`,
    `- ${L("generated.loadedSkillsLabel")}: ${skillRefs.length ? skillRefs.join(", ") : "-"}`,
    `- ${L("generated.modelRoute")}: ${payload.model_provider?.provider || "-"}/${payload.model_provider?.model || "-"}`,
    `- ${L("generated.nextStep")}: ${L("generated.createHostRunsInTheWebUiAndContinueStage2From")}`,
  ];
  return lines.join("\n");
}

export async function safe<T>(promise: Promise<T>): Promise<T | null> {
  try {
    return await promise;
  } catch {
    return null;
  }
}

import { getAccessToken, refreshSession } from "./auth";
import type { ObligationProjection } from "./types";
const API_BASE_STORAGE_KEY = "netsec.v2.apiBase";
const API_BASE_MIGRATION_KEY = "netsec.v2.apiBase.default-port-migrated";
export const API_BASE_CHANGED_EVENT = "netsec:v2-api-base-changed";
export const CONTROL_PLANE_SERVICE_ID = "netsec-control-plane";
export const CONTROL_PLANE_CONTRACT_VERSION = "netsec.control_plane/2";
export const CONTROL_PLANE_DEFAULT_PORT = 8000;
const REQUIRED_CONTROL_PLANE_CAPABILITIES = ["missions", "conversations", "agent_runtime", "action_requests"];

function configuredApiBase(): string {
  const value = (import.meta.env.VITE_NETSEC_API_BASE || "").trim().replace(/\/+$/, "");
  return value;
}

function defaultApiBase(): string {
  if (typeof window === "undefined") {
    return "";
  }
  const configured = configuredApiBase();
  if (configured) {
    return configured;
  }
  const { protocol, hostname, port } = window.location;
  if (port === "4173" || port === "5173") {
    return `${protocol}//${hostname || "127.0.0.1"}:${CONTROL_PLANE_DEFAULT_PORT}`;
  }
  return "";
}

export function getApiBase(): string {
  if (typeof window === "undefined") {
    return "";
  }
  migrateLegacyDefaultApiBase();
  return window.localStorage.getItem(API_BASE_STORAGE_KEY) || defaultApiBase();
}

export function setApiBase(value: string): string {
  if (typeof window === "undefined") {
    return "";
  }
  const previous = getApiBase();
  const normalized = value.trim().replace(/\/+$/, "");
  if (normalized) {
    window.localStorage.setItem(API_BASE_STORAGE_KEY, normalized);
  } else {
    window.localStorage.removeItem(API_BASE_STORAGE_KEY);
  }
  const next = getApiBase();
  if (next !== previous) {
    window.dispatchEvent(
      new CustomEvent(API_BASE_CHANGED_EVENT, {
        detail: { previous, next },
      }),
    );
  }
  return next;
}

function migrateLegacyDefaultApiBase(): void {
  const stored = window.localStorage.getItem(API_BASE_STORAGE_KEY);
  if (!stored || window.localStorage.getItem(API_BASE_MIGRATION_KEY)) {
    return;
  }
  const normalized = stored.trim().replace(/\/+$/, "");
  if (/^https?:\/\/(127\.0\.0\.1|localhost):8765$/i.test(normalized)) {
    const protocol = normalized.startsWith("https://") ? "https:" : "http:";
    const host = normalized.includes("localhost") ? "localhost" : "127.0.0.1";
    window.localStorage.setItem(API_BASE_STORAGE_KEY, `${protocol}//${host}:${CONTROL_PLANE_DEFAULT_PORT}`);
  }
  window.localStorage.setItem(API_BASE_MIGRATION_KEY, "1");
}

export function apiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) {
    return path;
  }
  const base = getApiBase();
  if (!base) {
    return path;
  }
  return `${base}${path.startsWith("/") ? path : `/${path}`}`;
}

function apiWebSocketUrl(path: string): string {
  const url = apiUrl(path);
  if (/^https:\/\//i.test(url)) {
    return url.replace(/^https:\/\//i, "wss://");
  }
  if (/^http:\/\//i.test(url)) {
    return url.replace(/^http:\/\//i, "ws://");
  }
  if (typeof window === "undefined") {
    return url;
  }
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}${url.startsWith("/") ? url : `/${url}`}`;
}

function errorMessage(payload: unknown, fallback: string): string {
  if (payload && typeof payload === "object" && "detail" in payload) {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      // FastAPI/pydantic validation errors are a list of {loc, msg, type}
      // objects.  The operator must read a sentence, not the schema path plus
      // the "Value error," wrapper: the control plane already writes a
      // readable target-shape message (see engagements.target_shape_problems).
      const messages = detail
        .map((item) => {
          if (item && typeof item === "object") {
            return String((item as { msg?: unknown }).msg || "")
              .replace(/^Value error,\s*/i, "")
              .trim();
          }
          return String(item).trim();
        })
        .filter((item) => item.length > 0);
      if (messages.length) return messages.join("；");
    }
    if (detail) return JSON.stringify(detail);
  }
  return fallback;
}

const READ_REQUEST_TIMEOUT_MS = 12_000;
const READ_REQUEST_RETRY_DELAYS_MS = [250, 750] as const;
const RETRYABLE_READ_STATUSES = new Set([429, 502, 503, 504]);
const MAX_CONCURRENT_READ_REQUESTS = 4;

let activeReadRequests = 0;
const readRequestWaiters: Array<() => void> = [];
const inFlightReads = new Map<string, Promise<Response>>();

function releaseReadRequestSlot(): void {
  activeReadRequests = Math.max(0, activeReadRequests - 1);
  const next = readRequestWaiters.shift();
  if (next) next();
}

function acquireReadRequestSlot(): Promise<() => void> {
  if (activeReadRequests < MAX_CONCURRENT_READ_REQUESTS) {
    activeReadRequests += 1;
    return Promise.resolve(releaseReadRequestSlot);
  }
  return new Promise((resolve) => {
    readRequestWaiters.push(() => {
      activeReadRequests += 1;
      resolve(releaseReadRequestSlot);
    });
  });
}

function isReadMethod(method: string | undefined): boolean {
  const normalized = String(method || "GET").toUpperCase();
  return normalized === "GET" || normalized === "HEAD";
}

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

async function fetchReadWithRetry(
  url: string,
  options: RequestInit,
): Promise<Response> {
  let lastError: unknown;
  for (let attempt = 0; attempt <= READ_REQUEST_RETRY_DELAYS_MS.length; attempt += 1) {
    if (options.signal?.aborted) throw options.signal.reason;
    const releaseSlot = await acquireReadRequestSlot();
    const controller = new AbortController();
    const abortFromCaller = () => controller.abort(options.signal?.reason);
    options.signal?.addEventListener("abort", abortFromCaller, { once: true });
    const timeout = window.setTimeout(
      () => controller.abort(new DOMException("Read request timed out", "TimeoutError")),
      READ_REQUEST_TIMEOUT_MS,
    );
    try {
      const response = await fetch(url, {
        ...options,
        signal: controller.signal,
      });
      if (
        attempt < READ_REQUEST_RETRY_DELAYS_MS.length &&
        RETRYABLE_READ_STATUSES.has(response.status)
      ) {
        await response.body?.cancel().catch(() => undefined);
        await wait(READ_REQUEST_RETRY_DELAYS_MS[attempt]);
        continue;
      }
      return response;
    } catch (error) {
      lastError = error;
      if (
        options.signal?.aborted ||
        attempt >= READ_REQUEST_RETRY_DELAYS_MS.length
      ) {
        throw error;
      }
      await wait(READ_REQUEST_RETRY_DELAYS_MS[attempt]);
    } finally {
      window.clearTimeout(timeout);
      options.signal?.removeEventListener("abort", abortFromCaller);
      releaseSlot();
    }
  }
  throw lastError instanceof Error ? lastError : new Error("Read request failed");
}

async function fetchSharedRead(
  url: string,
  options: RequestInit,
): Promise<Response> {
  if (options.signal) {
    return fetchReadWithRetry(url, options);
  }
  const headers = new Headers(options.headers || {});
  const cacheKey = `${url}\n${headers.get("Authorization") || ""}\n${headers.get("Accept-Language") || ""}`;
  let shared = inFlightReads.get(cacheKey);
  if (!shared) {
    shared = fetchReadWithRetry(url, options).finally(() => {
      if (inFlightReads.get(cacheKey) === shared) inFlightReads.delete(cacheKey);
    });
    inFlightReads.set(cacheKey, shared);
  }
  // Every caller owns a response body. Cloning at the boundary lets several
  // independently-mounted views share one identical GET without one of them
  // consuming the other's body stream.
  return (await shared).clone();
}

export async function requestJson<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const token = getAccessToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const idempotentRead = isReadMethod(options.method);
  const url = apiUrl(path);
  const response = idempotentRead
    ? await fetchSharedRead(url, { ...options, headers })
    : await fetch(url, { ...options, headers });
  if (response.status === 401 && !path.startsWith("/auth/")) {
    // Session expired: try a refresh once, then surface an auth-required error.
    if (await refreshSession()) {
      const retryHeaders = new Headers(headers);
      const retryToken = getAccessToken();
      if (retryToken) retryHeaders.set("Authorization", `Bearer ${retryToken}`);
      const retryOptions = { ...options, headers: retryHeaders };
      const retry = idempotentRead
        ? await fetchSharedRead(url, retryOptions)
        : await fetch(url, retryOptions);
      if (retry.ok) return (await retry.json()) as T;
      throw new Error("Session expired. Please sign in again.");
    }
    throw new Error("Session expired. Please sign in again.");
  }
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(errorMessage(payload, `HTTP ${response.status}`));
  }
  return payload as T;
}

export async function streamRuntimeV3Events(
  runId: string,
  after: number,
  onEvent: (sequence: number) => void,
  signal: AbortSignal,
): Promise<void> {
  let cursor = Math.max(0, after);
  while (!signal.aborted) {
    const headers = new Headers({ Accept: "text/event-stream" });
    const token = getAccessToken();
    if (token) headers.set("Authorization", `Bearer ${token}`);
    try {
      const response = await fetch(
        apiUrl(`/runtime-v3/runs/${encodeURIComponent(runId)}/stream?after=${cursor}`),
        { headers, signal, credentials: "same-origin" },
      );
      if (!response.ok) throw new Error(`SSE HTTP ${response.status}`);
      const reader = response.body?.getReader();
      if (!reader) return;
      const decoder = new TextDecoder();
      let buffer = "";
      while (!signal.aborted) {
        const { value, done } = await reader.read();
        if (done) return;
        buffer += decoder.decode(value, { stream: true });
        let boundary = buffer.indexOf("\n\n");
        while (boundary >= 0) {
          const block = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const idLine = block.split("\n").find((line) => line.startsWith("id:"));
          if (idLine) {
            const sequence = Number(idLine.slice(3).trim());
            if (Number.isFinite(sequence) && sequence > cursor) {
              cursor = sequence;
              onEvent(sequence);
            }
          }
          boundary = buffer.indexOf("\n\n");
        }
      }
    } catch {
      if (signal.aborted) return;
      await new Promise((resolve) => window.setTimeout(resolve, 2000));
    }
  }
}

export async function requestForm<T>(path: string, body: FormData, options: RequestInit = {}): Promise<T> {
  const response = await fetch(apiUrl(path), {
    ...options,
    method: options.method || "POST",
    body,
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(errorMessage(payload, `HTTP ${response.status}`));
  }
  return payload as T;
}

/**
 * Download a file produced by the control plane (report Markdown / findings
 * CSV).  The file name comes from `Content-Disposition` so the downloaded
 * artefact keeps the server's identity (engagement, revision, lifecycle,
 * findings level) instead of a browser-invented name.
 */
export async function downloadFile(
  path: string,
  fallbackName: string,
): Promise<{ filename: string; rows: number | null }> {
  const headers = new Headers();
  const token = getAccessToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const response = await fetch(apiUrl(path), { headers });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    throw new Error(errorMessage(payload, `HTTP ${response.status}`));
  }
  const blob = await response.blob();
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const renderedRows = response.headers.get("X-NetSec-Findings-Rows");
  const rowCount = renderedRows === null ? null : Number(renderedRows);
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = (match?.[1] || fallbackName).trim();
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
  return {
    filename: (match?.[1] || fallbackName).trim(),
    rows: Number.isFinite(rowCount) ? rowCount : null,
  };
}

function validateControlPlaneHealth(payload: unknown): unknown {
  if (!payload || typeof payload !== "object") {
    throw new Error("Control Plane health response is not a JSON object");
  }
  const health = payload as Record<string, unknown>;
  if (health.service_id !== CONTROL_PLANE_SERVICE_ID || health.contract_version !== CONTROL_PLANE_CONTRACT_VERSION) {
    throw new Error(
      `Incompatible Control Plane: expected ${CONTROL_PLANE_SERVICE_ID} ${CONTROL_PLANE_CONTRACT_VERSION}`,
    );
  }
  const capabilities = Array.isArray(health.capabilities) ? health.capabilities.map(String) : [];
  const missing = REQUIRED_CONTROL_PLANE_CAPABILITIES.filter((capability) => !capabilities.includes(capability));
  if (missing.length) {
    throw new Error(`Control Plane is missing required capabilities: ${missing.join(", ")}`);
  }
  return payload;
}

export const api = {
  health: () => requestJson("/health").then(validateControlPlaneHealth),
  systemStatus: () => requestJson("/system/status"),
  toolInventory: (refresh = false) => requestJson(`/tool-inventory${refresh ? "?refresh=true" : ""}`),
  projectMemory: () => requestJson("/project-memory"),
  updateProjectMemory: (body: unknown) =>
    requestJson("/project-memory", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  subagentProfiles: () => requestJson("/subagent-profiles"),
  updateSubagentProfile: (profileId: string, body: unknown) =>
    requestJson(`/subagent-profiles/${encodeURIComponent(profileId)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  resetSubagentProfile: (profileId: string) =>
    requestJson(`/subagent-profiles/${encodeURIComponent(profileId)}`, { method: "DELETE" }),
  agentRuntimeConfig: () => requestJson("/agent-runtime-config"),
  updateAgentRuntimeConfig: (body: unknown) =>
    requestJson("/agent-runtime-config", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  runtimeConfig: () => requestJson("/runtime-config"),
  updateRuntimeConfig: (body: unknown) =>
    requestJson("/runtime-config", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  checkRuntimeDatabase: (body: unknown) =>
    requestJson("/runtime-config/database:check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  migrateRuntimeDatabase: (body: unknown) =>
    requestJson("/runtime-config/database:migrate", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  checkRuntimeEmbedding: (body: unknown) =>
    requestJson("/runtime-config/embedding:check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  checkRuntimeReranker: (body: unknown) =>
    requestJson("/runtime-config/reranker:check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  checkRuntimeSearchIndex: (body: unknown) =>
    requestJson("/runtime-config/search-index:check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  checkRuntimeKnowledgeGraph: (body: unknown) =>
    requestJson("/runtime-config/knowledge-graph:check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  checkRuntimeObjectStorage: (body: unknown) =>
    requestJson("/runtime-config/object-storage:check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  modelProvider: () => requestJson("/model-provider"),
  modelProviderCapabilities: () => requestJson("/model-provider/capabilities"),
  checkModelProvider: (body: unknown) =>
    requestJson("/model-provider:check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  planOperatorIntake: (body: unknown) =>
    requestJson("/operator-intake:plan", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  operatorIntakePlanStream: (streamId: string, after: number) =>
    requestJson<{
      execution_id: string;
      turn_index: number;
      after: number;
      seq: number;
      text: string;
      done: boolean;
    }>(`/operator-intake:plan/stream?stream_id=${encodeURIComponent(streamId)}&after=${after}`),
  commitOperatorIntake: (body: unknown) =>
    requestJson("/operator-intake:commit", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  operatorIntakeHistory: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/operator-intake`),
  runFlowEval: (body: unknown) =>
    requestJson("/flow-evals:run", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  agentFramework: () => requestJson("/agent-framework"),
  agentFrameworkHostTargetGraph: () => requestJson("/agent-framework/host-target-graph"),
  channelJournal: (engagementId: string, missionId = "") =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/channel-journal${
      missionId ? `?mission_id=${encodeURIComponent(missionId)}` : ""
    }`),
  /**
   * The obligation ledger as the console reads it (C26/C52).  One projection, derived
   * from the recorded events on the server: the page never keeps its own notion of what
   * the run is working on.
   */
  obligations: (engagementId: string, missionId = "") => {
    const path = `/engagements/${encodeURIComponent(engagementId)}/obligations`;
    return requestJson<ObligationProjection>(
      missionId ? `${path}?mission_id=${encodeURIComponent(missionId)}` : path,
    );
  },
  engagementEvents: (engagementId: string, afterEvent = "") =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/events?limit=50${
        afterEvent ? `&after_event=${encodeURIComponent(afterEvent)}` : ""
      }`,
    ),
  recordChannelJournal: (
    engagementId: string,
    payload: Record<string, unknown>,
  ) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/channel-journal:record`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  canaries: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/canaries`),
  webTrafficExchanges: (engagementId: string, limit = 50) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/web-traffic/exchanges?limit=${encodeURIComponent(String(limit))}`,
    ),
  webTrafficTemplates: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/web-traffic/templates`),
  webTrafficIntruderRuns: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/web-traffic/intruder`),
  webTrafficCreateTemplate: (
    engagementId: string,
    payload: Record<string, unknown>,
  ) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/web-traffic/templates`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  webTrafficReplay: (
    engagementId: string,
    payload: Record<string, unknown>,
  ) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/web-traffic/replay`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  webTrafficIntruderRun: (
    engagementId: string,
    payload: Record<string, unknown>,
  ) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/web-traffic/intruder:run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  webTrafficIntruderRunDetail: (engagementId: string, runId: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/web-traffic/intruder/${encodeURIComponent(runId)}`,
    ),
  payloadGenerate: (
    engagementId: string,
    payload: Record<string, unknown>,
  ) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/payloads:generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  secretScanRun: (
    engagementId: string,
    payload: Record<string, unknown>,
  ) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/secret-scan:run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  proxySessionStart: (
    engagementId: string,
    payload: Record<string, unknown>,
  ) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/proxy:start`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  proxySessionStop: (
    engagementId: string,
    payload: Record<string, unknown>,
  ) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/proxy:stop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  apiContractPlan: (engagementId: string, contractId: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/api-contracts/${encodeURIComponent(contractId)}:plan`,
      { method: "POST" },
    ),
  channelGraph: (engagementId: string, missionId = "") =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/channel-graph${
      missionId ? `?mission_id=${encodeURIComponent(missionId)}` : ""
    }`),
  capabilityUsage: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/capability-usage`),
  learningRecommendations: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/learning`),
  learningGenerate: (engagementId: string, actorId = "operator") =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/learning:generate?actor_id=${encodeURIComponent(actorId)}`,
      { method: "POST" },
    ),
  ignoreLearningRecommendation: (engagementId: string, recommendationId: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/learning/${encodeURIComponent(recommendationId)}:ignore`,
      { method: "POST" },
    ),
  engagementAgentFrameworkState: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-framework/state`),
  engagementAgentFrameworkRuns: (engagementId: string, limit = 20) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-framework/runs?limit=${encodeURIComponent(String(limit))}`),
  dryRunEngagementAgentFrameworkGraph: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-framework/graph:dry-run`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  runEngagementAgentFrameworkGraph: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-framework/graph:run`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateModelProvider: (body: unknown) =>
    requestJson("/model-provider", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  updateModelRoleProfile: (role: string, body: unknown) =>
    requestJson(`/model-provider/roles/${encodeURIComponent(role)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  mcpConnectors: () => requestJson("/mcp-connectors"),
  updateMcpConnector: (serverId: string, body: unknown) =>
    requestJson(`/mcp-connectors/${encodeURIComponent(serverId)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  probeMcpConnector: (serverId: string, body: unknown) =>
    requestJson(`/mcp-connectors/${encodeURIComponent(serverId)}:probe`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteMcpConnector: (serverId: string, actorId = "operator", reason = "delete external MCP connector") => {
    const params = new URLSearchParams({ actor_id: actorId, reason });
    return requestJson(`/mcp-connectors/${encodeURIComponent(serverId)}?${params.toString()}`, {
      method: "DELETE",
    });
  },
  callExternalMcpTool: (engagementId: string, serverId: string, toolName: string, body: unknown) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/mcp-connectors/${encodeURIComponent(serverId)}/tools/${encodeURIComponent(
        toolName,
      )}:call`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    ),
  createEngagement: (body: unknown) =>
    requestJson("/engagements", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listEngagements: (options: { lightweight?: boolean } = { lightweight: true }) =>
    requestJson(
      `/engagements${options.lightweight === false ? "" : "?lightweight=true"}`,
    ),
  renameEngagement: (engagementId: string, title: string, actorId = "operator") =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}:rename?title=${encodeURIComponent(title)}&actor_id=${encodeURIComponent(actorId)}`, {
      method: "POST",
    }),
  renameConversation: (conversationId: string, title: string, actorId = "operator") =>
    requestJson(`/conversations/${encodeURIComponent(conversationId)}:rename?title=${encodeURIComponent(title)}&actor_id=${encodeURIComponent(actorId)}`, {
      method: "POST",
    }),
  upsertRoe: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/roe`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getRoe: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/roe`),
  missions: (options: { lightweight?: boolean } = {}) =>
    requestJson(`/missions${options.lightweight ? "?lightweight=true" : ""}`),
  engagementMissions: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/missions`),
  missionDetail: (missionId: string) => requestJson(`/missions/${encodeURIComponent(missionId)}`),
  engagementMissionDetail: (engagementId: string, missionId: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/missions/${encodeURIComponent(missionId)}`,
    ),
  missionConversations: (missionId: string) =>
    requestJson(`/missions/${encodeURIComponent(missionId)}/conversations`),
  conversationTimeline: (conversationId: string) =>
    requestJson(`/conversations/${encodeURIComponent(conversationId)}/timeline`),
  engagementConversationTimeline: (engagementId: string, conversationId: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/conversations/${encodeURIComponent(conversationId)}/timeline`,
    ),
  archiveConversation: (conversationId: string, actorId = "operator", reason = "archive conversation from Web UI") => {
    const params = new URLSearchParams({ actor_id: actorId, reason });
    return requestJson(`/conversations/${encodeURIComponent(conversationId)}?${params.toString()}`, {
      method: "DELETE",
    });
  },
  deleteEngagement: (engagementId: string, actorId = "operator", reason = "delete engagement from Web UI") => {
    const params = new URLSearchParams({ actor_id: actorId, reason });
    return requestJson(`/engagements/${encodeURIComponent(engagementId)}?${params.toString()}`, {
      method: "DELETE",
    });
  },
  restoreConversation: (conversationId: string, actorId = "operator", reason = "restore conversation from Web UI") => {
    const params = new URLSearchParams({ actor_id: actorId, reason });
    return requestJson(`/conversations/${encodeURIComponent(conversationId)}:restore?${params.toString()}`, {
      method: "POST",
    });
  },
  conversationActionRequests: (conversationId: string) =>
    requestJson(`/conversations/${encodeURIComponent(conversationId)}/action-requests`),
  engagementConversationActionRequests: (engagementId: string, conversationId: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/conversations/${encodeURIComponent(conversationId)}/action-requests`,
    ),
  proposeActionRequest: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/action-requests:propose`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  decideActionRequest: (actionRequestId: string, body: unknown) =>
    requestJson(`/action-requests/${encodeURIComponent(actionRequestId)}:decide`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  agentConversations: (includeArchived = false, lightweight = true) =>
    requestJson(
      `/agent-conversations?include_archived=${includeArchived ? "true" : "false"}${
        lightweight && !includeArchived ? "&lightweight=true" : ""
      }`,
    ),
  engagementAgentConversations: (engagementId: string, includeArchived = false) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/agent-conversations?include_archived=${includeArchived ? "true" : "false"}`,
    ),
  listAssets: (engagementId: string) => requestJson(`/engagements/${encodeURIComponent(engagementId)}/assets`),
  ingestAssets: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/assets:ingest`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  approveAssets: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/assets:approve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  rejectAssets: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/assets:reject`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  selectTargets: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/targets:select`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  quotas: (engagementId: string) => requestJson(`/engagements/${encodeURIComponent(engagementId)}/quotas`),
  adjustQuotas: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/quotas:adjust`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  assetGraph: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/asset-graph`),
  stage1Recommendations: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/stage1/recommendations`),
  stage1Correlations: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/stage1/correlations`),
  attackGraphExpand: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/attack-graph:expand`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  webAssessment: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/web-assessment`),
  asmDepth: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/asm-depth`),
  passiveDiscovery: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/passive-discovery:run`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  passiveDiscoveryTools: () => requestJson("/web-intel/passive-discovery/tools"),
  webSurfaceTools: () => requestJson("/web-intel/web-surface/tools"),
  probeWebSurface: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/web-surface:probe`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  flowState: (engagementId: string) => requestJson(`/engagements/${encodeURIComponent(engagementId)}/flow-state`),
  agentContext: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-context`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  readAgentResource: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/resources:read`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  agentRuntime: (engagementId: string, lightweight = false) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/agent-runtime${lightweight ? "?lightweight=1" : ""}`,
    ),
  agentGraph: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-graph`),
  agentGraphAgentEvents: (engagementId: string, agentId: string, limit = 30) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/agent-graph/agents/${encodeURIComponent(agentId)}/events?limit=${encodeURIComponent(String(limit))}`,
    ),
  httpExchanges: (engagementId: string, limit = 50) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/http-exchanges?limit=${encodeURIComponent(String(limit))}`),
  agentRuntimeDispatchJobs: (engagementId: string, limit = 50) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/dispatch-jobs?limit=${encodeURIComponent(String(limit))}`),
  agentRuntimeWorkerPool: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/worker-pool`),
  updateAgentRuntimeWorkerPool: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/worker-pool`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  tickAgentRuntimeWorkerPool: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/worker-pool:tick`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  agentRuntimeWorkerPoolRunners: (engagementId: string, staleAfterSeconds = 120) =>
    requestJson(
      `/engagements/${encodeURIComponent(
        engagementId,
      )}/agent-runtime/worker-pool/runners?stale_after_seconds=${encodeURIComponent(String(staleAfterSeconds))}`,
    ),
  workerPoolServicePreflight: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/worker-pool/service-preflight`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  materializeAgentRuntimePlan: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime:materialize-plan`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  conversationMemory: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/conversation-memory`),
  queryConversationMemory: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/conversation-memory:query`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  annotateConversationMemory: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/conversation-memory:annotate`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  createAgentRuntimeTask: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  claimNextAgentRuntimeTask: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks:claim-next`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  tickAgentRuntimeScheduler: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime:scheduler-tick`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  dispatchAgentRuntimeTasks: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime:dispatch`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  dispatchAgentRuntimeLoop: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime:dispatch-loop`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateAgentRuntimeTask: (engagementId: string, taskId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(taskId)}:update`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  leaseAgentRuntimeTask: (engagementId: string, taskId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(taskId)}:lease`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  heartbeatAgentRuntimeTask: (engagementId: string, taskId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(taskId)}:heartbeat`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  releaseAgentRuntimeTask: (engagementId: string, taskId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(taskId)}:release`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  cancelAgentRuntimeTask: (engagementId: string, taskId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(taskId)}:cancel`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  reportAgentRuntimeWorkerResult: (engagementId: string, taskId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(taskId)}:worker-report`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  retryAgentRuntimeTask: (engagementId: string, taskId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(taskId)}:retry`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  modelStreamTail: (engagementId: string, taskId: string, executionId: string, after: number) =>
    requestJson<{
      execution_id: string;
      turn_index: number;
      after: number;
      seq: number;
      text: string;
      done: boolean;
    }>(
      `/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(taskId)}/model-stream` +
        `?execution_id=${encodeURIComponent(executionId)}&after=${after}`,
    ),
  agentRuntimeTaskExecutionEnvelope: (engagementId: string, taskId: string, actorId = "web_console") =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(
        taskId,
      )}/execution-envelope?actor_id=${encodeURIComponent(actorId)}`,
    ),
  agentRuntimeTaskToolLoop: (engagementId: string, taskId: string, limit = 50) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/agent-runtime/tasks/${encodeURIComponent(
        taskId,
      )}/tool-loop?limit=${encodeURIComponent(String(limit))}`,
    ),
  agentRuntimeSessionCockpit: (engagementId: string, sessionId: string, taskId = "", includeSnapshot = false) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/agent-runtime/sessions/${encodeURIComponent(
        sessionId,
      )}/cockpit?${new URLSearchParams({
        ...(taskId ? { task_id: taskId } : {}),
        ...(includeSnapshot ? { include_snapshot: "true" } : {}),
      }).toString()}`,
    ),
  pauseAgentRuntimeSession: (engagementId: string, sessionId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/sessions/${encodeURIComponent(sessionId)}:pause`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  continueAgentRuntimeSession: (engagementId: string, sessionId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/sessions/${encodeURIComponent(sessionId)}:continue`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  forkAgentRuntimeSession: (engagementId: string, sessionId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime/sessions/${encodeURIComponent(sessionId)}:fork`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  forkConversation: (conversationId: string, body: unknown) =>
    requestJson(`/conversations/${encodeURIComponent(conversationId)}:fork`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  archiveAgentRuntimeSession: (
    engagementId: string,
    sessionId: string,
    actorId = "operator",
    reason = "archive conversation from Web UI",
  ) => {
    const params = new URLSearchParams({ actor_id: actorId, reason });
    return requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/agent-runtime/sessions/${encodeURIComponent(sessionId)}?${params.toString()}`,
      { method: "DELETE" },
    );
  },
  reapExpiredAgentRuntimeLeases: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-runtime:reap-expired-leases`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  inspectAgentTools: (body: unknown) =>
    requestJson("/agent-tools:inspect", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  inspectEngagementAgentTools: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-tools:inspect`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  evaluateAgentProposal: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-proposals:evaluate`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  readiness: (engagementId: string) => requestJson(`/engagements/${encodeURIComponent(engagementId)}/readiness`),
  events: (
    engagementId: string,
    options: {
      afterEventId?: string | null;
      limit?: number;
      latest?: boolean;
      eventTypes?: readonly string[];
    } = {},
  ) => {
    const params = new URLSearchParams();
    if (options.afterEventId) {
      params.set("after_event_id", options.afterEventId);
    }
    if (options.limit) {
      params.set("limit", String(options.limit));
    }
    if (options.latest && !options.afterEventId) {
      params.set("latest", "true");
    }
    if (options.eventTypes?.length) {
      params.set("event_types", options.eventTypes.join(","));
    }
    const suffix = params.toString() ? `?${params.toString()}` : "";
    return requestJson(`/engagements/${encodeURIComponent(engagementId)}/events${suffix}`);
  },

  evidenceMaterialIndex: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/evidence:material-index`) as Promise<{
      engagement_id: string;
      entries: Record<
        string,
        {
          tool_id?: string;
          method?: string;
          url?: string;
          command?: string;
          summary?: string;
          facts?: string;
        }
      >;
    }>,
  eventsStreamUrl: (
    engagementId: string,
    options: {
      afterEventId?: string | null;
      maxEvents?: number;
      idleTimeoutSeconds?: number;
      pollIntervalSeconds?: number;
    } = {},
  ) => {
    const params = new URLSearchParams();
    const token = getAccessToken();
    if (token) {
      params.set("access_token", token);
    }
    if (options.afterEventId) {
      params.set("after_event_id", options.afterEventId);
    }
    if (options.maxEvents) {
      params.set("max_events", String(options.maxEvents));
    }
    if (options.idleTimeoutSeconds !== undefined) {
      params.set("idle_timeout_seconds", String(options.idleTimeoutSeconds));
    }
    if (options.pollIntervalSeconds !== undefined) {
      params.set("poll_interval_seconds", String(options.pollIntervalSeconds));
    }
    const suffix = params.toString() ? `?${params.toString()}` : "";
    return apiUrl(`/engagements/${encodeURIComponent(engagementId)}/events:stream${suffix}`);
  },
  eventsWebSocketUrl: (
    engagementId: string,
    options: {
      afterEventId?: string | null;
      maxEvents?: number;
      idleTimeoutSeconds?: number;
      pollIntervalSeconds?: number;
    } = {},
  ) => {
    const params = new URLSearchParams();
    const token = getAccessToken();
    if (token) {
      params.set("access_token", token);
    }
    if (options.afterEventId) {
      params.set("after_event_id", options.afterEventId);
    }
    if (options.maxEvents) {
      params.set("max_events", String(options.maxEvents));
    }
    if (options.idleTimeoutSeconds !== undefined) {
      params.set("idle_timeout_seconds", String(options.idleTimeoutSeconds));
    }
    if (options.pollIntervalSeconds !== undefined) {
      params.set("poll_interval_seconds", String(options.pollIntervalSeconds));
    }
    const suffix = params.toString() ? `?${params.toString()}` : "";
    return apiWebSocketUrl(`/engagements/${encodeURIComponent(engagementId)}/events:ws${suffix}`);
  },
  agentActions: (engagementId: string) => requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-actions`),
  approveAgentAction: (engagementId: string, actionId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-actions/${encodeURIComponent(actionId)}:approve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  rejectAgentAction: (engagementId: string, actionId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-actions/${encodeURIComponent(actionId)}:reject`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  completeAgentAction: (engagementId: string, actionId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-actions/${encodeURIComponent(actionId)}:complete`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  previewAgentActionRetry: (engagementId: string, actionId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-actions/${encodeURIComponent(actionId)}/retry-preview`),
  retryAgentAction: (engagementId: string, actionId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/agent-actions/${encodeURIComponent(actionId)}:retry`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  evidence: (engagementId: string) => requestJson(`/engagements/${encodeURIComponent(engagementId)}/evidence`),
  hostEvidenceSyncs: (engagementId: string, runId?: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/host-runs/evidence-syncs${
        runId ? `?run_id=${encodeURIComponent(runId)}` : ""
      }`,
    ),
  hostEvidenceSyncDetail: (engagementId: string, syncId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/host-runs/evidence-syncs/${encodeURIComponent(syncId)}`),
  reportConfig: () => requestJson("/settings/report-config") as Promise<{ language: "zh-CN" | "en-US" }>,
  updateReportConfig: (body: { language: "zh-CN" | "en-US" }) =>
    requestJson("/settings/report-config", { method: "PUT", body: JSON.stringify(body) }) as Promise<{ language: "zh-CN" | "en-US" }>,
  report: (engagementId: string, options: { language?: string; view?: "live" | "latest" | "final"; kind?: "results" | "audit" } = {}) => {
    const params = new URLSearchParams();
    if (options.language) params.set("language", options.language);
    if (options.view) params.set("view", options.view);
    if (options.kind) params.set("kind", options.kind);
    const suffix = params.toString() ? `?${params.toString()}` : "";
    return requestJson(`/engagements/${encodeURIComponent(engagementId)}/report${suffix}`);
  },
  missionReport: (missionId: string, options: { engagementId?: string; language?: string; conversationId?: string; view?: "live" | "latest" | "final"; kind?: "results" | "audit" } = {}) => {
    const params = new URLSearchParams();
    if (options.language) params.set("language", options.language);
    if (options.conversationId) params.set("conversation_id", options.conversationId);
    if (options.view) params.set("view", options.view);
    if (options.kind) params.set("kind", options.kind);
    const suffix = params.toString() ? `?${params.toString()}` : "";
    const path = options.engagementId
      ? `/engagements/${encodeURIComponent(options.engagementId)}/missions/${encodeURIComponent(missionId)}/report${suffix}`
      : `/missions/${encodeURIComponent(missionId)}/report${suffix}`;
    return requestJson(path);
  },
  engagementReports: (engagementId: string, language = "en-US", kind: "results" | "audit" = "results") =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/reports?language=${encodeURIComponent(language)}&kind=${kind}`),
  runReportWriter: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/report-writer:run`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  enqueueReportWriter: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/report-writer:enqueue`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  readEngagementResource: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/resources:read`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  createEngagementReportDraft: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/reports:draft`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  missionReports: (engagementId: string, missionId: string, conversationId = "", language = "en-US", kind: "results" | "audit" = "results") => {
    const params = new URLSearchParams({ language });
    if (conversationId) params.set("conversation_id", conversationId);
    params.set("kind", kind);
    return requestJson(`/engagements/${encodeURIComponent(engagementId)}/missions/${encodeURIComponent(missionId)}/reports?${params.toString()}`);
  },
  createMissionReportDraft: (missionId: string, body: unknown) =>
    requestJson(`/missions/${encodeURIComponent(missionId)}/reports:draft`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  persistedReport: (reportId: string) => requestJson(`/reports/${encodeURIComponent(reportId)}`),
  submitReport: (reportId: string, body: unknown) =>
    requestJson(`/reports/${encodeURIComponent(reportId)}:submit`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  finalizeReport: (reportId: string, body: unknown) =>
    requestJson(`/reports/${encodeURIComponent(reportId)}:finalize`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  reopenReport: (reportId: string, body: unknown) =>
    requestJson(`/reports/${encodeURIComponent(reportId)}:reopen`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteReportRevision: (reportId: string, body: unknown) =>
    requestJson(`/reports/${encodeURIComponent(reportId)}:delete`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  hostRuns: (engagementId: string) => requestJson(`/engagements/${encodeURIComponent(engagementId)}/host-runs`),
  hostTargetLoopState: (engagementId: string, runId: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/host-runs/${encodeURIComponent(runId)}/target-loop/state?compact=true`,
    ),
  previewHandoff: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/handoffs:preview`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  prepareHostRuns: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/host-runs:prepare`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listTestIdentities: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/test-identities`),
  engagementAnalytics: (engagementId: string, stage = "all") =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/analytics?stage=${encodeURIComponent(stage)}`),
  // The project-level stop and its way back: cancelling pauses every conversation of the
  // project and blocks resuming until it is restored.
  cancelEngagementLifecycle: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/lifecycle:cancel`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  restoreEngagementLifecycle: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/lifecycle:restore`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  engagementSpans: (engagementId: string, runId = "", executionId = "") =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/spans${
        runId || executionId
          ? `?${new URLSearchParams({ ...(runId ? { run_id: runId } : {}), ...(executionId ? { execution_id: executionId } : {}) }).toString()}`
          : ""
      }`,
    ),
  hooks: () => requestJson("/hooks"),
  upsertHook: (hookId: string, body: unknown) =>
    requestJson(`/hooks/${encodeURIComponent(hookId)}`, { method: "PUT", body: JSON.stringify(body) }),
  deleteHook: (hookId: string) => requestJson(`/hooks/${encodeURIComponent(hookId)}`, { method: "DELETE" }),
  schedules: () => requestJson("/schedules"),
  upsertSchedule: (scheduleId: string, body: unknown) =>
    requestJson(`/schedules/${encodeURIComponent(scheduleId)}`, { method: "PUT", body: JSON.stringify(body) }),
  deleteSchedule: (scheduleId: string) =>
    requestJson(`/schedules/${encodeURIComponent(scheduleId)}`, { method: "DELETE" }),
  checkSchedules: () => requestJson("/schedules:check", { method: "POST" }),
  notificationRules: () => requestJson("/notifications/rules"),
  upsertNotificationRule: (ruleId: string, body: unknown) =>
    requestJson(`/notifications/rules/${encodeURIComponent(ruleId)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  deleteNotificationRule: (ruleId: string) =>
    requestJson(`/notifications/rules/${encodeURIComponent(ruleId)}`, { method: "DELETE" }),
  notificationOutbox: () => requestJson("/notifications/outbox"),
  secrets: () => requestJson("/secrets"),
  upsertSecret: (name: string, value: string) =>
    requestJson(`/secrets/${encodeURIComponent(name)}`, {
      method: "PUT",
      body: JSON.stringify({ value }),
    }),
  deleteSecret: (name: string) => requestJson(`/secrets/${encodeURIComponent(name)}`, { method: "DELETE" }),
  rotateSecrets: () => requestJson("/secrets:rotate", { method: "POST" }),
  credentialProviders: () => requestJson("/credential-providers"),
  checkCredentialProvider: (providerId: string, kind: "reachable" | "usable") =>
    requestJson(`/credential-providers/${encodeURIComponent(providerId)}:check?kind=${kind}`, { method: "POST" }),
  updateCredentialProviderSettings: (providerId: string, body: unknown) =>
    requestJson(`/credential-providers/${encodeURIComponent(providerId)}:settings`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  runRetention: (dryRun: boolean) =>
    requestJson(`/retention:run?dry_run=${dryRun}`, { method: "POST" }),
  configAudit: () => requestJson("/config/audit"),
  learnedCves: () => requestJson("/cve-intel/learned"),
  approveLearnedCve: (entryId: string) => requestJson(`/cve-intel/learned/${encodeURIComponent(entryId)}:approve`, { method: "POST" }),
  rejectLearnedCve: (entryId: string) => requestJson(`/cve-intel/learned/${encodeURIComponent(entryId)}:reject`, { method: "POST" }),
  learnedPayloads: () => requestJson("/payloads:learned"),
  submitLearnedPayload: (body: unknown) =>
    requestJson("/payloads:learned", { method: "POST", body: JSON.stringify(body) }),
  approveLearnedPayload: (entryId: string) =>
    requestJson(`/payloads:learned/${encodeURIComponent(entryId)}:approve`, { method: "POST" }),
  rejectLearnedPayload: (entryId: string) =>
    requestJson(`/payloads:learned/${encodeURIComponent(entryId)}:reject`, { method: "POST" }),
  evidenceLearning: () => requestJson("/evidence-learning"),
  approveEvidenceLearning: (entryId: string) =>
    requestJson(`/evidence-learning/${encodeURIComponent(entryId)}:approve`, { method: "POST" }),
  rejectEvidenceLearning: (entryId: string) =>
    requestJson(`/evidence-learning/${encodeURIComponent(entryId)}:reject`, { method: "POST" }),
  probeSpecs: () => requestJson("/probe-specs"),
  probeSpecCandidates: () => requestJson("/probe-specs:candidates"),
  approveProbeSpecCandidate: (candidateId: string) =>
    requestJson(`/probe-specs:candidates/${encodeURIComponent(candidateId)}:approve`, { method: "POST" }),
  rejectProbeSpecCandidate: (candidateId: string) =>
    requestJson(`/probe-specs:candidates/${encodeURIComponent(candidateId)}:reject`, { method: "POST" }),
  rollbackConfig: (snapshotId: string) =>
    requestJson(`/config/audit/${encodeURIComponent(snapshotId)}:rollback`, { method: "POST" }),
  modelDiscovery: () => requestJson("/model-discovery"),
  modelPricing: () => requestJson("/model-pricing"),
  playbooks: () => requestJson("/playbooks"),
  runPlaybook: (playbookId: string, body: unknown) =>
    requestJson(`/playbooks/${encodeURIComponent(playbookId)}:run`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  playbookRuns: (playbookId: string) =>
    requestJson(`/playbooks/${encodeURIComponent(playbookId)}/runs`),
  regression: () => requestJson("/regression"),
  runRegression: (body: unknown) => requestJson("/regression:run", { method: "POST", body: JSON.stringify(body) }),
  regressionRuns: () => requestJson("/regression/runs"),
  createTestIdentity: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/test-identities`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  revokeTestIdentity: (engagementId: string, identityId: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/test-identities/${encodeURIComponent(identityId)}:revoke?actor_id=operator`,
      { method: "POST" },
    ),
  cancelHostRun: (engagementId: string, runId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/host-runs/${encodeURIComponent(runId)}:cancel`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  syncHostRunEvidence: (engagementId: string, runId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/host-runs/${encodeURIComponent(runId)}:sync-evidence`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  prepareResumeHostRun: (engagementId: string, runId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/host-runs/${encodeURIComponent(runId)}:prepare-resume`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  hostRunRecovery: (engagementId: string, runId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/host-runs/${encodeURIComponent(runId)}/recovery`),
  knowledgeSearch: (body: unknown) =>
    requestJson("/knowledge:search", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  runKnowledgeEvaluation: (body: unknown) =>
    requestJson("/knowledge/evaluations:run", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  knowledgeEvaluations: () => requestJson("/knowledge/evaluations"),
  knowledgeSources: () => requestJson("/knowledge/sources"),
  knowledgeCatalog: () => requestJson("/knowledge/catalog?include_non_production=true&include_expired=true"),
  importKnowledgeSource: (body: unknown) =>
    requestJson("/knowledge/sources:upsert", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateKnowledgeSourceStatus: (sourceId: string, body: unknown) =>
    requestJson(`/knowledge/sources/${encodeURIComponent(sourceId)}:status`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  knowledgeSourceVersions: (sourceId: string) =>
    requestJson(`/knowledge/sources/${encodeURIComponent(sourceId)}/versions`),
  diffKnowledgeSourceVersions: (sourceId: string, body: unknown) =>
    requestJson(`/knowledge/sources/${encodeURIComponent(sourceId)}/versions:diff`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  rollbackKnowledgeSource: (sourceId: string, body: unknown) =>
    requestJson(`/knowledge/sources/${encodeURIComponent(sourceId)}:rollback`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  fetchNetworkContext: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/knowledge/network-context:fetch`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  knowledgeIndexRuns: (options: { limit?: number; offset?: number } = {}) => {
    const params = new URLSearchParams();
    if (options.limit) params.set("limit", String(options.limit));
    if (options.offset) params.set("offset", String(options.offset));
    const suffix = params.toString() ? `?${params.toString()}` : "";
    return requestJson(`/knowledge/index-runs${suffix}`);
  },
  knowledgeDocuments: (options: { limit?: number; offset?: number } = {}) => {
    const params = new URLSearchParams();
    if (options.limit) params.set("limit", String(options.limit));
    if (options.offset) params.set("offset", String(options.offset));
    const suffix = params.toString() ? `?${params.toString()}` : "";
    return requestJson(`/knowledge/documents${suffix}`);
  },
  knowledgeReconciliation: () => requestJson("/knowledge/reconciliation"),
  knowledgeObjectGcPreview: (minimumAgeSeconds = 86400) =>
    requestJson(`/knowledge/objects/gc-preview?minimum_age_seconds=${encodeURIComponent(String(minimumAgeSeconds))}`),
  collectKnowledgeObjectGarbage: (body: unknown) =>
    requestJson("/knowledge/objects:gc", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  knowledgeGraph: (sourceId?: string) => {
    const query = sourceId ? `?source_id=${encodeURIComponent(sourceId)}` : "";
    return requestJson(`/knowledge/graph${query}`);
  },
  knowledgeGraphCandidates: (sourceId?: string, status?: string) => {
    const query = new URLSearchParams();
    if (sourceId) query.set("source_id", sourceId);
    if (status) query.set("status", status);
    const suffix = query.size ? `?${query.toString()}` : "";
    return requestJson(`/knowledge/graph/candidates${suffix}`);
  },
  reviewKnowledgeGraphCandidate: (candidateId: string, body: unknown) =>
    requestJson(`/knowledge/graph/candidates/${encodeURIComponent(candidateId)}:review`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  knowledgeDocument: (documentId: string) =>
    requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}`),
  uploadKnowledgeDocument: (body: FormData) => requestForm("/knowledge/documents:upload", body),
  ingestKnowledgeUrl: (body: unknown) =>
    requestJson("/knowledge/documents:url", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateKnowledgeDocumentStatus: (documentId: string, body: unknown) =>
    requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}:status`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  rollbackKnowledgeDocument: (documentId: string, body: unknown) =>
    requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}:rollback`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  retryKnowledgeDocument: (documentId: string, version?: number) => {
    const query = version ? `?version=${encodeURIComponent(String(version))}` : "";
    return requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}:retry${query}`, { method: "POST" });
  },
  reprocessKnowledgeDocument: (documentId: string, body: unknown) =>
    requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}:reprocess`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  cleanupKnowledgeDocumentVersion: (documentId: string, version: number) =>
    requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}/versions/${encodeURIComponent(String(version))}`, {
      method: "DELETE",
    }),
  purgeKnowledgeDocument: (documentId: string, body: unknown) =>
    requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}`, {
      method: "DELETE",
      body: JSON.stringify(body),
    }),
  adoptKnowledgeCatalogSource: (sourceId: string, body: unknown) =>
    requestJson(`/knowledge/catalog/${encodeURIComponent(sourceId)}:adopt`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  purgeKnowledgeCatalogSource: (sourceId: string, body: unknown) =>
    requestJson(`/knowledge/catalog/${encodeURIComponent(sourceId)}`, {
      method: "DELETE",
      body: JSON.stringify(body),
    }),
  refreshKnowledgeDocument: (documentId: string) =>
    requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}:refresh`, { method: "POST" }),
  controlKnowledgeDocumentRefresh: (documentId: string, body: unknown) =>
    requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}:refresh-control`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  previewKnowledgeDocument: (documentId: string, version?: number) => {
    const query = version ? `?version=${encodeURIComponent(String(version))}` : "";
    return requestJson(`/knowledge/documents/${encodeURIComponent(documentId)}/preview${query}`);
  },
  knowledgeDocumentContentUrl: (documentId: string, version?: number) => {
    const query = version ? `?version=${encodeURIComponent(String(version))}` : "";
    return apiUrl(`/knowledge/documents/${encodeURIComponent(documentId)}/content${query}`);
  },
  reindexKnowledge: (body: unknown) =>
    requestJson("/knowledge:reindex", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  scheduleReindexKnowledge: (body: unknown) =>
    requestJson("/knowledge:reindex:schedule", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  skills: () => requestJson("/skills"),
  createSkill: (body: unknown) =>
    requestJson("/skills", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  skillDetail: (skillName: string) => requestJson(`/skills/${encodeURIComponent(skillName)}/detail`),
  skillResource: (skillName: string, resourcePath: string) =>
    requestJson(
      `/skills/${encodeURIComponent(skillName)}/resources/${resourcePath
        .split("/")
        .map((part) => encodeURIComponent(part))
        .join("/")}`,
    ),
  updateSkillAvailability: (skillName: string, body: unknown) =>
    requestJson(`/skills/${encodeURIComponent(skillName)}:availability`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  engagementSkillSelection: (engagementId: string) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/skills:selection`),
  updateEngagementSkillSelection: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/skills:selection`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  missionSkillSelection: (missionId: string, options: { conversationId?: string } = {}) => {
    const params = new URLSearchParams();
    if (options.conversationId) params.set("conversation_id", options.conversationId);
    const query = params.toString();
    return requestJson(`/missions/${encodeURIComponent(missionId)}/skills:selection${query ? `?${query}` : ""}`);
  },
  updateMissionSkillSelection: (missionId: string, body: unknown) =>
    requestJson(`/missions/${encodeURIComponent(missionId)}/skills:selection`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  missionKnowledgeSelection: (missionId: string, options: { conversationId?: string } = {}) => {
    const params = new URLSearchParams();
    if (options.conversationId) params.set("conversation_id", options.conversationId);
    const query = params.toString();
    return requestJson(`/missions/${encodeURIComponent(missionId)}/knowledge:selection${query ? `?${query}` : ""}`);
  },
  updateMissionKnowledgeSelection: (missionId: string, body: unknown) =>
    requestJson(`/missions/${encodeURIComponent(missionId)}/knowledge:selection`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  recommendSkills: (body: unknown) =>
    requestJson("/skills:recommend", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  searchSkills: (q: string, limit = 30) =>
    requestJson(`/skills:search?q=${encodeURIComponent(q)}&limit=${limit}`),
  skillDrafts: () => requestJson("/skills/drafts"),
  reviewSkillDraft: (skillName: string, body: unknown) =>
    requestJson(`/skills/drafts/${encodeURIComponent(skillName)}:review`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  requestSkillPublication: (engagementId: string, skillName: string) =>
    requestJson(
      `/engagements/${encodeURIComponent(engagementId)}/skills/drafts/${encodeURIComponent(skillName)}:request-publication`,
      { method: "POST" },
    ),
  distillSkillDraft: (engagementId: string, body: unknown) =>
    requestJson(`/engagements/${encodeURIComponent(engagementId)}/skills:draft`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  runtimeV3Run: (runId: string) =>
    requestJson(`/runtime-v3/runs/${encodeURIComponent(runId)}`),
  startRuntimeV3EngagementRun: (engagementId: string, body: unknown) =>
    requestJson(`/runtime-v3/engagements/${encodeURIComponent(engagementId)}/runs`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  runtimeV3CompatibilityRun: (runId: string) =>
    requestJson(`/runtime-v3/compat/runs/${encodeURIComponent(runId)}`),
  decideRuntimeV3Approval: (runId: string, approvalId: string, approved: boolean) =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/approvals/${encodeURIComponent(approvalId)}`,
      {
        method: "POST",
        body: JSON.stringify({ approved }),
      },
    ),
  pauseRuntimeV3Run: (runId: string, body: unknown = { reason: "operator_request" }) =>
    requestJson(`/runtime-v3/runs/${encodeURIComponent(runId)}:pause`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  resumeRuntimeV3Run: (runId: string, body: unknown = { reason: "operator_request" }) =>
    requestJson(`/runtime-v3/runs/${encodeURIComponent(runId)}:resume`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  cancelRuntimeV3Run: (runId: string, body: unknown = { reason: "operator_request" }) =>
    requestJson(`/runtime-v3/runs/${encodeURIComponent(runId)}:cancel`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  engagementRuntimeV3Run: (engagementId: string, runId: string) =>
    requestJson(
      `/runtime-v3/engagements/${encodeURIComponent(engagementId)}/host-runs/${encodeURIComponent(runId)}`,
    ),
};

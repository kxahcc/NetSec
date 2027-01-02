import { AUTH_REQUIRED_EVENT } from "./auth";
const API_BASE_STORAGE_KEY = "netsec.v3.apiBase";
export const API_BASE_CHANGED_EVENT = "netsec:v3-api-base-changed";
export const CONTROL_PLANE_SERVICE_ID = "netsec-control-plane";
export const CONTROL_PLANE_CONTRACT_VERSION = "netsec.control_plane/3";
export const CONTROL_PLANE_DEFAULT_PORT = 8000;
const REQUIRED_CONTROL_PLANE_CAPABILITIES = [
  "runtime_v3",
  "projects",
  "work_sessions",
  "agent_runs",
  "knowledge",
  "skills",
  "model_provider",
  "mcp_connectors",
  "secrets",
];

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


function errorMessage(payload: unknown, fallback: string): string {
  if (payload && typeof payload === "object" && "detail" in payload) {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      // FastAPI/pydantic validation errors are a list of {loc, msg, type}
      // objects.  The operator must read a sentence, not the schema path plus
      // the "Value error," wrapper: the control plane already writes a
      // readable target-shape message.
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
    if (detail && typeof detail === "object" && !Array.isArray(detail)) {
      const structured = detail as { message?: unknown; code?: unknown };
      if (typeof structured.message === "string" && structured.message.trim()) {
        return structured.message.trim();
      }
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
  const cacheKey = `${url}\n${headers.get("Accept-Language") || ""}`;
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
  const requestOptions: RequestInit = { ...options, headers, credentials: "include" };
  const idempotentRead = isReadMethod(options.method);
  const url = apiUrl(path);
  const response = idempotentRead
    ? await fetchSharedRead(url, requestOptions)
    : await fetch(url, requestOptions);
  if (response.status === 401 && !path.startsWith("/auth/")) {
    window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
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
    try {
      const response = await fetch(
        apiUrl(`/runtime-v3/runs/${encodeURIComponent(runId)}/stream?after=${cursor}`),
        { headers, signal, credentials: "include" },
      );
      if (response.status === 401) {
        window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
        return;
      }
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
  const headers = new Headers(options.headers || {});
  const response = await fetch(apiUrl(path), {
    ...options,
    method: options.method || "POST",
    headers,
    credentials: "include",
    body,
  });
  if (response.status === 401) window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(errorMessage(payload, `HTTP ${response.status}`));
  }
  return payload as T;
}

/**
 * Download a file produced by the control plane (report Markdown / findings
 * CSV).  The file name comes from `Content-Disposition` so the downloaded
 * artefact keeps the server's identity (project, revision, lifecycle,
 * findings level) instead of a browser-invented name.
 */
interface DownloadedFilePayload {
  blob: Blob;
  filename: string;
  mediaType: string;
  rows: number | null;
}

async function fetchFilePayload(
  path: string,
  fallbackName: string,
  signal?: AbortSignal,
): Promise<DownloadedFilePayload> {
  const headers = new Headers();
  const response = await fetch(apiUrl(path), { headers, credentials: "include", signal });
  if (response.status === 401) window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    throw new Error(errorMessage(payload, `HTTP ${response.status}`));
  }
  const blob = await response.blob();
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const renderedRows = response.headers.get("X-NetSec-Findings-Rows");
  const rowCount = renderedRows === null ? null : Number(renderedRows);
  return {
    blob,
    filename: (match?.[1] || fallbackName).trim(),
    mediaType: response.headers.get("Content-Type") || blob.type || "",
    rows: Number.isFinite(rowCount) ? rowCount : null,
  };
}

export async function downloadFile(
  path: string,
  fallbackName: string,
): Promise<{ filename: string; rows: number | null }> {
  const downloaded = await fetchFilePayload(path, fallbackName);
  const url = URL.createObjectURL(downloaded.blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = downloaded.filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
  return {
    filename: downloaded.filename,
    rows: downloaded.rows,
  };
}

export async function fetchRuntimeV3Artifact(
  runId: string,
  artifactId: string,
  signal?: AbortSignal,
): Promise<{ blob: Blob; filename: string; mediaType: string }> {
  const downloaded = await fetchFilePayload(
    `/runtime-v3/runs/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(artifactId)}`,
    `${artifactId}.bin`,
    signal,
  );
  return {
    blob: downloaded.blob,
    filename: downloaded.filename,
    mediaType: downloaded.mediaType,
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
  toolInventory: (refresh = false, environmentProfile = "") => {
    const params = new URLSearchParams();
    if (refresh) params.set("refresh", "true");
    if (environmentProfile) params.set("environment_profile", environmentProfile);
    const query = params.toString();
    return requestJson(`/tool-inventory${query ? `?${query}` : ""}`);
  },
  runtimeConfig: () => requestJson("/runtime-config"),
  runtimePolicy: () => requestJson("/runtime-v3/runtime-policy"),
  updateRuntimePolicy: (body: unknown) =>
    requestJson("/runtime-v3/runtime-policy", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  runtimeNotifications: (options: { unreadOnly?: boolean; limit?: number } = {}) => {
    const params = new URLSearchParams();
    if (options.unreadOnly) params.set("unread_only", "true");
    if (options.limit) params.set("limit", String(options.limit));
    const search = params.toString();
    const suffix = search ? `?${search}` : "";
    return requestJson(`/runtime-v3/notifications${suffix}`);
  },
  markRuntimeNotificationRead: (notificationId: string) =>
    requestJson(`/runtime-v3/notifications/${encodeURIComponent(notificationId)}:read`, {
      method: "POST",
    }),
  markAllRuntimeNotificationsRead: () =>
    requestJson("/runtime-v3/notifications:read-all", {
      method: "POST",
    }),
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
  modelProviderChoices: () => requestJson("/model-provider/choices"),
  modelProviderModels: (options: { provider?: string; query?: string; limit?: number } = {}) => {
    const params = new URLSearchParams();
    if (options.provider) params.set("provider", options.provider);
    if (options.query) params.set("query", options.query);
    if (options.limit) params.set("limit", String(options.limit));
    const suffix = params.size ? `?${params.toString()}` : "";
    return requestJson(`/model-provider/models${suffix}`);
  },
  runtimeV3ModelRoles: () => requestJson("/model-provider/v3-roles"),
  checkModelProvider: (body: unknown) =>
    requestJson("/model-provider:check", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateModelProvider: (body: unknown) =>
    requestJson("/model-provider", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  runtimeOnboarding: () => requestJson("/runtime-v3/onboarding"),
  completeRuntimeOnboarding: (skipped = false) =>
    requestJson("/runtime-v3/onboarding:complete", {
      method: "POST",
      body: JSON.stringify({ skipped }),
    }),
  updateModelRoleProfile: (role: string, body: unknown) =>
    requestJson(`/model-provider/roles/${encodeURIComponent(role)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  projectMaterials: (projectId: string, includeArchived = false) =>
    requestJson(`/runtime-v3/projects/${encodeURIComponent(projectId)}/materials?include_archived=${includeArchived ? "true" : "false"}`),
  uploadProjectMaterial: (projectId: string, body: FormData) =>
    requestForm(`/runtime-v3/projects/${encodeURIComponent(projectId)}/materials:upload`, body),
  importProjectGitMaterial: (projectId: string, body: unknown) =>
    requestJson(`/runtime-v3/projects/${encodeURIComponent(projectId)}/materials:git`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  retryProjectMaterial: (projectId: string, materialId: string) =>
    requestJson(`/runtime-v3/projects/${encodeURIComponent(projectId)}/materials/${encodeURIComponent(materialId)}:retry`, {
      method: "POST",
    }),
  projectMaterialPreview: (projectId: string, materialId: string) =>
    requestJson(`/runtime-v3/projects/${encodeURIComponent(projectId)}/materials/${encodeURIComponent(materialId)}/preview`),
  projectMaterialFilePreview: (projectId: string, materialId: string, path: string) => {
    const params = new URLSearchParams({ path });
    return requestJson(`/runtime-v3/projects/${encodeURIComponent(projectId)}/materials/${encodeURIComponent(materialId)}/preview/file?${params.toString()}`);
  },
  archiveProjectMaterial: (projectId: string, materialId: string, actorId = "operator", reason = "project material archived") => {
    const params = new URLSearchParams({ actor_id: actorId, reason });
    return requestJson(`/runtime-v3/projects/${encodeURIComponent(projectId)}/materials/${encodeURIComponent(materialId)}?${params.toString()}`, {
      method: "DELETE",
    });
  },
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
  operatorEnvironmentProfiles: () => requestJson("/runtime-v3/operator/environment-profiles"),
  operatorEnvironmentReadiness: (profileId: string, probe = true) => {
    const params = new URLSearchParams({ probe: String(probe) });
    return requestJson(
      `/runtime-v3/operator/environment-profiles/${encodeURIComponent(profileId)}/readiness?${params.toString()}`,
    );
  },
  operatorEnvironmentExecutables: (profileId: string, query = "", limit = 200) => {
    const params = new URLSearchParams({ query, limit: String(limit) });
    return requestJson(
      `/runtime-v3/operator/environment-profiles/${encodeURIComponent(profileId)}/executables?${params.toString()}`,
    );
  },
  upsertOperatorEnvironmentProfile: (profileId: string, body: unknown) =>
    requestJson(`/runtime-v3/operator/environment-profiles/${encodeURIComponent(profileId)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  deleteOperatorEnvironmentProfile: (profileId: string) =>
    requestJson(`/runtime-v3/operator/environment-profiles/${encodeURIComponent(profileId)}`, {
      method: "DELETE",
    }),
  operatorExternalCliTools: () => requestJson("/runtime-v3/operator/external-tools"),
  upsertOperatorExternalCliTool: (capabilityId: string, body: unknown) =>
    requestJson(`/runtime-v3/operator/external-tools/${encodeURIComponent(capabilityId)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  importOperatorExternalCliTools: (body: unknown) =>
    requestJson("/runtime-v3/operator/external-tools:import", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteOperatorExternalCliTool: (capabilityId: string) =>
    requestJson(`/runtime-v3/operator/external-tools/${encodeURIComponent(capabilityId)}`, {
      method: "DELETE",
    }),
  probeOperatorExternalCliTool: (body: unknown) =>
    requestJson("/runtime-v3/operator/external-tools:probe", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  upsertSecret: (name: string, value: string) =>
    requestJson(`/secrets/${encodeURIComponent(name)}`, {
      method: "PUT",
      body: JSON.stringify({ value }),
    }),
  deleteSecret: (name: string) =>
    requestJson(`/secrets/${encodeURIComponent(name)}`, { method: "DELETE" }),
  credentialProviders: () => requestJson("/credential-providers"),
  checkCredentialProvider: (providerId: string, kind: "reachable" | "usable") =>
    requestJson(`/credential-providers/${encodeURIComponent(providerId)}:check?kind=${kind}`, { method: "POST" }),
  modelPricing: () => requestJson("/model-pricing"),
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
  knowledgeCatalog: () => requestJson("/knowledge/catalog?include_non_production=true&include_expired=true"),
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
  searchSkills: (q: string, limit = 30) =>
    requestJson(`/skills:search?q=${encodeURIComponent(q)}&limit=${limit}`),
  runtimeV3Run: (runId: string, language?: "zh-CN" | "en-US") =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}${
        language ? `?language=${encodeURIComponent(language)}` : ""
      }`,
    ),
  runtimeV3Runs: (limit = 100, projectId?: string) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (projectId) params.set("project_id", projectId);
    return requestJson(`/runtime-v3/runs?${params.toString()}`);
  },
  runtimeV3TraceExchanges: (runId: string, query: Record<string, string | number | undefined> = {}) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && String(value).trim() !== "") {
        params.set(key, String(value));
      }
    }
    const suffix = params.size ? `?${params.toString()}` : "";
    return requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/trace-exchanges${suffix}`,
    );
  },
  runtimeV3TraceExchange: (runId: string, exchangeId: string) =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/trace-exchanges/${encodeURIComponent(exchangeId)}`,
    ),
  runtimeV3TraceRequest: (runId: string, exchangeId: string) =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/trace-exchanges/${encodeURIComponent(exchangeId)}/request`,
    ),
  runtimeV3TraceResponse: (runId: string, exchangeId: string) =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/trace-exchanges/${encodeURIComponent(exchangeId)}/response`,
    ),
  downloadRuntimeV3TraceExchange: (
    runId: string,
    exchangeId: string,
    kind: "request" | "response",
  ) =>
    downloadFile(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/trace-exchanges/${encodeURIComponent(exchangeId)}/download?kind=${kind}`,
      `trace-${exchangeId}-${kind}.json`,
    ),
  runtimeV3TraceFacets: (runId: string) =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/trace-facets`,
    ),
  runtimeV3TraceTools: (
    runId: string,
    query: Record<string, string | number | undefined> = {},
  ) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && String(value).trim() !== "") {
        params.set(key, String(value));
      }
    }
    const suffix = params.size ? `?${params.toString()}` : "";
    return requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/trace-tools${suffix}`,
    );
  },
  runtimeV3TraceLogs: (
    runId: string,
    query: Record<string, string | number | undefined> = {},
  ) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && String(value).trim() !== "") {
        params.set(key, String(value));
      }
    }
    const suffix = params.size ? `?${params.toString()}` : "";
    return requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/trace-logs${suffix}`,
    );
  },
  runtimeV3Catalog: (projectId: string) =>
    requestJson(
      `/runtime-v3/projects/${encodeURIComponent(projectId)}/catalog`,
    ),
  uploadRuntimeV3TaskPackage: (projectId: string, body: FormData) =>
    requestForm(
      `/runtime-v3/projects/${encodeURIComponent(projectId)}/packages:upload`,
      body,
    ),
  createRuntimeV3BenchmarkBrief: (body: unknown) =>
    requestJson("/runtime-v3/benchmark-briefs", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getRuntimeV3BenchmarkBrief: (jobId: string) =>
    requestJson(`/runtime-v3/benchmark-briefs/${encodeURIComponent(jobId)}`),
  preflightRuntimeV3Adapter: (projectId: string, adapterId: string) =>
    requestJson(
      `/runtime-v3/projects/${encodeURIComponent(projectId)}/adapters:preflight`,
      {
        method: "POST",
        body: JSON.stringify({ adapter_id: adapterId }),
      },
    ),
  downloadRuntimeV3Artifact: (runId: string, artifactId: string) =>
    downloadFile(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(artifactId)}`,
      `${artifactId}.bin`,
    ),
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
  runtimeV3TaskBoard: (runId: string) =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/task-board`,
    ),
  steerRuntimeV3TaskBoard: (
    runId: string,
    body: { message: string; scope?: string; intent_id?: string; request_id?: string },
  ) =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/task-board/steer`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    ),
  cancelRuntimeV3TaskIntent: (
    runId: string,
    intentId: string,
    body: { reason?: string } = { reason: "operator_request" },
  ) =>
    requestJson(
      `/runtime-v3/runs/${encodeURIComponent(runId)}/task-board/intents/${encodeURIComponent(intentId)}:cancel`,
      {
        method: "POST",
        body: JSON.stringify(body),
      },
    ),
};

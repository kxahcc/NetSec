import { requestJson } from "../api";
import type {
  ProductConfigSnapshot,
  ProductCreateRequest,
  ProductReadModel,
  ProductResourceOptions,
  ProductResourcePolicy,
  ProjectRunLaunchResponse,
  ProjectTaskListResponse,
  ProductView,
  RunAgentTree,
  WorkSessionCreateRequest,
  WorkSessionDeliveryContract,
  WorkSessionKind,
  WorkSessionListResponse,
  WorkSessionRunCreateRequest,
  WorkSessionView,
} from "../types/product-v3";

const enc = encodeURIComponent;

function queryString(values: Record<string, string | number | undefined>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== "") params.set(key, String(value));
  }
  const query = params.toString();
  return query ? `?${query}` : "";
}

export const productApi = {
  listProjects: () => requestJson<ProductView[]>("/runtime-v3/projects"),

  getProject: (projectId: string) =>
    requestJson<ProductView>(`/runtime-v3/projects/${enc(projectId)}`),

  createProject: (body: ProductCreateRequest) =>
    requestJson<ProductView>("/runtime-v3/projects", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  renameProject: (projectId: string, title: string, reason = "project renamed") =>
    requestJson<ProductView>(`/runtime-v3/projects/${enc(projectId)}`, {
      method: "PATCH",
      body: JSON.stringify({ title, reason }),
    }),

  updateProject: (
    projectId: string,
    body: {
      title?: string;
      risk_mode?: string;
      quotas?: unknown;
      roe_notes?: string;
      objectives?: string;
      new_roots?: string[];
      reason?: string;
    },
  ) =>
    requestJson<ProductView>(`/runtime-v3/projects/${enc(projectId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),

  expandProjectScope: (projectId: string, roots: string[], reason = "scope expanded") =>
    requestJson<ProductView>(`/runtime-v3/projects/${enc(projectId)}/scope-roots`, {
      method: "POST",
      body: JSON.stringify({ roots, reason }),
    }),

  configSnapshots: (projectId: string, limit = 20) =>
    requestJson<ProductConfigSnapshot[]>(
      `/runtime-v3/projects/${enc(projectId)}/config-snapshots${queryString({ limit })}`,
    ),

  resourceOptions: (projectId: string) =>
    requestJson<ProductResourceOptions>(
      `/runtime-v3/projects/${enc(projectId)}/resource-options`,
    ),

  updateResourcePolicy: (
    projectId: string,
    policy: ProductResourcePolicy,
    reason = "project resource policy update",
  ) =>
    requestJson<ProductView>(`/runtime-v3/projects/${enc(projectId)}/resource-policy`, {
      method: "PUT",
      body: JSON.stringify({ policy, reason }),
    }),

  listWorkSessions: (options: { projectId?: string; kind?: WorkSessionKind } = {}) =>
    requestJson<WorkSessionListResponse>(
      `/runtime-v3/work-sessions${queryString({
        project_id: options.projectId,
        kind: options.kind,
      })}`,
    ),

  createWorkSession: (body: WorkSessionCreateRequest) =>
    requestJson<WorkSessionView>("/runtime-v3/work-sessions", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  createProjectWorkSession: (
    projectId: string,
    body: {
      kind: WorkSessionKind;
      title: string;
      objective?: string;
      delivery_contract?: WorkSessionDeliveryContract | null;
      metadata?: Record<string, unknown>;
    },
  ) =>
    requestJson<WorkSessionView>(
      `/runtime-v3/projects/${enc(projectId)}/work-sessions`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  getWorkSession: (workSessionId: string) =>
    requestJson<WorkSessionView>(
      `/runtime-v3/work-sessions/${enc(workSessionId)}`,
    ),

  updateWorkSession: (
    workSessionId: string,
    body: {
      title?: string;
      objective?: string;
      delivery_contract?: WorkSessionDeliveryContract | null;
      metadata?: Record<string, unknown>;
    },
  ) =>
    requestJson<WorkSessionView>(
      `/runtime-v3/work-sessions/${enc(workSessionId)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    ),

  startWorkSessionRun: (
    workSessionId: string,
    body: WorkSessionRunCreateRequest,
  ) =>
    requestJson<ProjectRunLaunchResponse>(
      `/runtime-v3/work-sessions/${enc(workSessionId)}/runs`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  getProjectTasks: (
    projectId: string,
    options: {
      sourceKind?: string;
      status?: string;
      taskType?: string;
      continuityMode?: string;
      deliveryMode?: string;
      workSessionId?: string;
      offset?: number;
      limit?: number;
    } = {},
  ) =>
    requestJson<ProjectTaskListResponse>(
      `/runtime-v3/projects/${enc(projectId)}/tasks${queryString({
        source_kind: options.sourceKind,
        status: options.status,
        task_type: options.taskType,
        continuity_mode: options.continuityMode,
        delivery_mode: options.deliveryMode,
        work_session_id: options.workSessionId,
        offset: options.offset,
        limit: options.limit,
      })}`,
    ),

  getProjectReadModel: (projectId: string) =>
    requestJson<ProductReadModel>(`/runtime-v3/projects/${enc(projectId)}/read-model`),

  getRunAgentTree: (runId: string) =>
    requestJson<RunAgentTree>(`/runtime-v3/runs/${enc(runId)}/agent-tree`),
};

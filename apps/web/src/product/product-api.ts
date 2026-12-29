import { requestJson } from "../api";
import type {
  AssessmentAdmissionPolicy,
  AssessmentPlanProposalAcceptance,
  AssessmentPlanProposalView,
  AssessmentPlanCreateRequest,
  AssessmentPlanView,
  AssessmentTemplateView,
  AssessmentWorkItemCreateRequest,
  AssessmentWorkItemLaunchResponse,
  AssessmentWorkItemView,
  ProjectOverviewView,
  ProjectRelationProjection,
  AssessmentPerspectiveId,
  ProductConfigSnapshot,
  ProductCreateRequest,
  ProjectCapabilityResultsResponse,
  ProductReadModel,
  ProjectResourceMatrixView,
  ProductResourceOptions,
  ProductResourcePolicy,
  ProjectMemoryView,
  ProjectRunLaunchResponse,
  ProjectTaskListResponse,
  ProductTriggerDispatchBatchView,
  ProductTriggerDispatchView,
  ProductTriggerRuleCreateRequest,
  ProductTriggerRuleUpdateRequest,
  ProductTriggerRuleView,
  ProductView,
  ProjectDossierView,
  ReportExportView,
  RunAgentTree,
  RunReportDetailView,
  SustainedOperationListView,
  SustainedOperationView,
  UnifiedResourceCatalogView,
  WorkSessionCreateRequest,
  WorkSessionDeliveryContract,
  WorkSessionExecutionDefaults,
  WorkSessionKind,
  WorkSessionListResponse,
  WorkSessionRunCreateRequest,
  WorkSessionView,
} from "../types/product-v3";
import type { ProjectRunAnalyticsView } from "../types/runtime-v3";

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

  getResourceCatalog: () =>
    requestJson<UnifiedResourceCatalogView>("/runtime-v3/resources/catalog"),

  getProjectResourceMatrix: (projectId: string) =>
    requestJson<ProjectResourceMatrixView>(
      `/runtime-v3/projects/${enc(projectId)}/resource-matrix`,
    ),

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
      default_target_context?: "lab" | "live" | "competition";
      default_continuity_mode?: "single_run" | "sustained";
      quotas?: unknown;
      roe_notes?: string;
      objectives?: string;
      new_roots?: string[];
      assessment_focus?: AssessmentPerspectiveId[];
      default_environment_profile?: string;
      model_policy?: unknown;
      memory_policy?: unknown;
      reason?: string;
    },
  ) =>
    requestJson<ProductView>(`/runtime-v3/projects/${enc(projectId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),

  deleteProject: (projectId: string) =>
    requestJson<{ project_id: string; deleted: boolean }>(
      `/runtime-v3/projects/${enc(projectId)}`,
      { method: "DELETE" },
    ),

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

  getProjectMemory: (
    projectId: string,
    options: {
      workSessionId?: string;
      layer?: string;
      includeDeleted?: boolean;
      auditMemoryId?: string;
      limit?: number;
    } = {},
  ) =>
    requestJson<ProjectMemoryView>(
      `/runtime-v3/projects/${enc(projectId)}/memory${queryString({
        work_session_id: options.workSessionId,
        layer: options.layer,
        include_deleted: options.includeDeleted ? "true" : undefined,
        audit_memory_id: options.auditMemoryId,
        limit: options.limit,
      })}`,
    ),

  deleteProjectMemory: (
    projectId: string,
    memoryId: string,
    reason = "operator_delete",
  ) =>
    requestJson<{ project_id: string; memory_id: string; deleted: boolean }>(
      `/runtime-v3/projects/${enc(projectId)}/memory/${enc(memoryId)}${queryString({ reason })}`,
      { method: "DELETE" },
    ),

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
      execution_defaults?: WorkSessionExecutionDefaults;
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
      execution_defaults?: WorkSessionExecutionDefaults;
      metadata?: Record<string, unknown>;
    },
  ) =>
    requestJson<WorkSessionView>(
      `/runtime-v3/work-sessions/${enc(workSessionId)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    ),

  deleteWorkSession: (workSessionId: string) =>
    requestJson<{ work_session_id: string; deleted: boolean }>(
      `/runtime-v3/work-sessions/${enc(workSessionId)}`,
      { method: "DELETE" },
    ),

  startWorkSessionRun: (
    workSessionId: string,
    body: WorkSessionRunCreateRequest,
  ) =>
    requestJson<ProjectRunLaunchResponse>(
      `/runtime-v3/work-sessions/${enc(workSessionId)}/runs`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  listProjectOperations: (projectId: string, includeTerminal = false, limit = 100) =>
    requestJson<SustainedOperationListView>(
      `/runtime-v3/projects/${enc(projectId)}/operations${queryString({
        include_terminal: includeTerminal ? "true" : "false",
        limit,
      })}`,
    ),

  getRuntimeV3Operation: (operationId: string) =>
    requestJson<SustainedOperationView>(
      `/runtime-v3/operations/${enc(operationId)}`,
    ),

  pauseRuntimeV3Operation: (operationId: string, reason = "operator_request") =>
    requestJson<SustainedOperationView>(
      `/runtime-v3/operations/${enc(operationId)}:pause`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  resumeRuntimeV3Operation: (
    operationId: string,
    reason = "operator_resume",
    maxTotalSteps?: number,
  ) =>
    requestJson<SustainedOperationView>(
      `/runtime-v3/operations/${enc(operationId)}:resume`,
      {
        method: "POST",
        body: JSON.stringify({
          reason,
          max_total_steps: maxTotalSteps,
        }),
      },
    ),

  cancelRuntimeV3Operation: (operationId: string, reason = "operator_cancel") =>
    requestJson<SustainedOperationView>(
      `/runtime-v3/operations/${enc(operationId)}:cancel`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  signalRuntimeV3Operation: (
    operationId: string,
    signal: string,
    reason = "operator_signal",
  ) =>
    requestJson<SustainedOperationView>(
      `/runtime-v3/operations/${enc(operationId)}:signal`,
      { method: "POST", body: JSON.stringify({ signal, reason }) },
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

  getProjectCapabilityResults: (
    projectId: string,
    options: {
      runId?: string;
      resultKind?: string;
      capabilityId?: string;
      assetType?: string;
      assetValue?: string;
      offset?: number;
      limit?: number;
    } = {},
  ) =>
    requestJson<ProjectCapabilityResultsResponse>(
      `/runtime-v3/projects/${enc(projectId)}/capability-results${queryString({
        run_id: options.runId,
        result_kind: options.resultKind,
        capability_id: options.capabilityId,
        asset_type: options.assetType,
        asset_value: options.assetValue,
        offset: options.offset,
        limit: options.limit,
      })}`,
    ),

  getProjectAnalytics: (projectId: string) =>
    requestJson<ProjectRunAnalyticsView>(
      `/runtime-v3/projects/${enc(projectId)}/analytics`,
    ),

  getProjectDossier: (projectId: string) =>
    requestJson<ProjectDossierView>(
      `/runtime-v3/projects/${enc(projectId)}/dossier`,
    ),

  getRunReportDetail: (
    projectId: string,
    runId: string,
    language?: "zh-CN" | "en-US",
  ) =>
    requestJson<RunReportDetailView>(
      `/runtime-v3/projects/${enc(projectId)}/reports/${enc(runId)}${queryString({ language })}`,
    ),

  exportProjectDossier: (
    projectId: string,
    format: "markdown" | "json" = "markdown",
    language: "zh-CN" | "en-US" = "en-US",
  ) =>
    requestJson<ReportExportView>(
      `/runtime-v3/projects/${enc(projectId)}/dossier/export${queryString({ format, language })}`,
    ),

  exportRunReport: (
    projectId: string,
    runId: string,
    format: "markdown" | "json" = "markdown",
    language: "zh-CN" | "en-US" = "en-US",
  ) =>
    requestJson<ReportExportView>(
      `/runtime-v3/projects/${enc(projectId)}/reports/${enc(runId)}/export${queryString({ format, language })}`,
    ),

  getProjectOverview: (projectId: string) =>
    requestJson<ProjectOverviewView>(`/runtime-v3/projects/${enc(projectId)}/overview`),

  getProjectAdmission: (projectId: string) =>
    requestJson<AssessmentAdmissionPolicy>(`/runtime-v3/projects/${enc(projectId)}/admission`),

  getAssessmentTemplates: (projectId: string) =>
    requestJson<AssessmentTemplateView[]>(
      `/runtime-v3/assessment-templates${queryString({ project_id: projectId })}`,
    ),

  listAssessmentPlans: (projectId: string, includeArchived = false) =>
    requestJson<AssessmentPlanView[]>(
      `/runtime-v3/projects/${enc(projectId)}/assessment-plans${queryString({
        include_archived: includeArchived ? 1 : undefined,
      })}`,
    ),

  createAssessmentPlan: (projectId: string, body: AssessmentPlanCreateRequest) =>
    requestJson<AssessmentPlanView>(`/runtime-v3/projects/${enc(projectId)}/assessment-plans`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  updateAssessmentPlan: (planId: string, body: Partial<AssessmentPlanCreateRequest> & { reason?: string }) =>
    requestJson<AssessmentPlanView>(`/runtime-v3/assessment-plans/${enc(planId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),

  archiveAssessmentPlan: (planId: string, reason = "archived by operator") =>
    requestJson<AssessmentPlanView>(`/runtime-v3/assessment-plans/${enc(planId)}:archive`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),

  listWorkItems: (projectId: string, options: { planId?: string; includeArchived?: boolean } = {}) =>
    requestJson<AssessmentWorkItemView[]>(
      `/runtime-v3/projects/${enc(projectId)}/work-items${queryString({
        plan_id: options.planId,
        include_archived: options.includeArchived ? 1 : undefined,
      })}`,
    ),

  createWorkItem: (projectId: string, body: AssessmentWorkItemCreateRequest) =>
    requestJson<AssessmentWorkItemView>(`/runtime-v3/projects/${enc(projectId)}/work-items`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  updateWorkItem: (workItemId: string, body: Partial<AssessmentWorkItemCreateRequest> & { reason?: string }) =>
    requestJson<AssessmentWorkItemView>(`/runtime-v3/work-items/${enc(workItemId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),

  archiveWorkItem: (workItemId: string, reason = "archived by operator") =>
    requestJson<AssessmentWorkItemView>(`/runtime-v3/work-items/${enc(workItemId)}:archive`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),

  launchWorkItem: (
    workItemId: string,
    idempotencyKey = "",
    responseLanguage: "auto" | "zh-CN" | "en-US" = "auto",
  ) =>
    requestJson<AssessmentWorkItemLaunchResponse>(`/runtime-v3/work-items/${enc(workItemId)}:launch`, {
      method: "POST",
      body: JSON.stringify({
        idempotency_key: idempotencyKey,
        response_language: responseLanguage,
      }),
    }),

  listTriggerRules: (projectId: string) =>
    requestJson<ProductTriggerRuleView[]>(
      `/runtime-v3/projects/${enc(projectId)}/trigger-rules`,
    ),

  createTriggerRule: (
    projectId: string,
    body: ProductTriggerRuleCreateRequest,
  ) =>
    requestJson<ProductTriggerRuleView>(
      `/runtime-v3/projects/${enc(projectId)}/trigger-rules`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  updateTriggerRule: (
    ruleId: string,
    body: ProductTriggerRuleUpdateRequest,
  ) =>
    requestJson<ProductTriggerRuleView>(
      `/runtime-v3/trigger-rules/${enc(ruleId)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    ),

  archiveTriggerRule: (ruleId: string, reason = "archived from project overview") =>
    requestJson<ProductTriggerRuleView>(
      `/runtime-v3/trigger-rules/${enc(ruleId)}`,
      { method: "DELETE", body: JSON.stringify({ reason }) },
    ),

  enqueueTriggerRule: (ruleId: string, idempotencyKey = "", reason = "") =>
    requestJson<ProductTriggerDispatchView>(
      `/runtime-v3/trigger-rules/${enc(ruleId)}:enqueue`,
      {
        method: "POST",
        body: JSON.stringify({
          idempotency_key: idempotencyKey,
          reason: reason || "operator enqueued trigger rule",
        }),
      },
    ),

  listTriggerDispatches: (
    projectId: string,
    options: { status?: string; ruleId?: string; limit?: number } = {},
  ) =>
    requestJson<ProductTriggerDispatchView[]>(
      `/runtime-v3/projects/${enc(projectId)}/trigger-dispatches${queryString({
        status: options.status,
        rule_id: options.ruleId,
        limit: options.limit,
      })}`,
    ),

  confirmTriggerDispatch: (dispatchId: string) =>
    requestJson<ProductTriggerDispatchView>(
      `/runtime-v3/trigger-dispatches/${enc(dispatchId)}:confirm`,
      { method: "POST", body: "{}" },
    ),

  cancelTriggerDispatch: (
    dispatchId: string,
    reason = "operator cancelled trigger dispatch",
  ) =>
    requestJson<ProductTriggerDispatchView>(
      `/runtime-v3/trigger-dispatches/${enc(dispatchId)}:cancel`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  dispatchTriggerQueue: (projectId: string, maxBatch = 8) =>
    requestJson<ProductTriggerDispatchBatchView>(
      `/runtime-v3/projects/${enc(projectId)}/trigger-dispatches:dispatch${queryString({
        max_batch: maxBatch,
      })}`,
      { method: "POST" },
    ),

  getProjectRelations: (projectId: string, options: { relationType?: string; offset?: number; limit?: number } = {}) =>
    requestJson<ProjectRelationProjection>(
      `/runtime-v3/projects/${enc(projectId)}/relations${queryString({
        relation_type: options.relationType,
        offset: options.offset,
        limit: options.limit,
      })}`,
    ),

  listPlanProposals: (projectId: string, status = "") =>
    requestJson<AssessmentPlanProposalView[]>(
      `/runtime-v3/projects/${enc(projectId)}/plan-proposals${queryString({ status })}`,
    ),

  acceptPlanProposal: (proposalId: string) =>
    requestJson<AssessmentPlanProposalAcceptance>(
      `/runtime-v3/plan-proposals/${enc(proposalId)}:accept`,
      { method: "POST", body: "{}" },
    ),

  rejectPlanProposal: (proposalId: string, reason = "") =>
    requestJson<AssessmentPlanProposalView>(
      `/runtime-v3/plan-proposals/${enc(proposalId)}:reject`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),

  getRunAgentTree: (runId: string) =>
    requestJson<RunAgentTree>(`/runtime-v3/runs/${enc(runId)}/agent-tree`),
};

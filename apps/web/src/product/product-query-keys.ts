export const productQueryKeys = {
  projects: ["product-v3", "projects"] as const,
  resourceCatalog: ["product-v3", "resource-catalog"] as const,
  project: (projectId: string) => ["product-v3", "project", projectId] as const,
  projectResourceMatrix: (projectId: string) =>
    ["product-v3", "project-resource-matrix", projectId] as const,
  resourceOptions: (projectId: string) =>
    ["product-v3", "resource-options", projectId] as const,
  configSnapshots: (projectId: string) =>
    ["product-v3", "config-snapshots", projectId] as const,
  projectMemory: (
    projectId: string,
    layer = "",
    includeDeleted = false,
  ) => ["product-v3", "project-memory", projectId, layer, includeDeleted] as const,
  readModel: (projectId: string) => ["product-v3", "read-model", projectId] as const,
  capabilityResults: (projectId: string, runId = "", filters: Record<string, unknown> = {}) =>
    ["product-v3", "capability-results", projectId, runId || "all", filters] as const,
  analytics: (projectId: string) => ["product-v3", "analytics", projectId] as const,
  dossier: (projectId: string) => ["product-v3", "dossier", projectId] as const,
  reportDetail: (projectId: string, runId: string, language?: string) =>
    ["product-v3", "report-detail", projectId, runId, language || ""] as const,
  overview: (projectId: string) => ["product-v3", "overview", projectId] as const,
  admission: (projectId: string) => ["product-v3", "admission", projectId] as const,
  assessmentTemplates: (projectId: string) =>
    ["product-v3", "assessment-templates", projectId] as const,
  triggerRules: (projectId: string) =>
    ["product-v3", "trigger-rules", projectId] as const,
  triggerDispatches: (projectId: string) =>
    ["product-v3", "trigger-dispatches", projectId] as const,
  projectRelations: (projectId: string) =>
    ["product-v3", "project-relations", projectId] as const,
  workSessions: (projectId?: string, kind?: string) =>
    ["product-v3", "work-sessions", projectId || "all", kind || "all"] as const,
  workSession: (workSessionId: string) =>
    ["product-v3", "work-session", workSessionId] as const,
  operation: (operationId: string) =>
    ["product-v3", "operation", operationId] as const,
  projectOperations: (projectId: string, includeTerminal = false) =>
    ["product-v3", "project-operations", projectId, includeTerminal] as const,
  tasks: (projectId: string, filters: Record<string, unknown>) =>
    ["product-v3", "tasks", projectId, filters] as const,
  agentTree: (runId: string) => ["product-v3", "agent-tree", runId] as const,
};

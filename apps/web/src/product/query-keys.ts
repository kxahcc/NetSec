export const netsecQueryKeys = {
  global: {
    root: ["netsec", "global"] as const,
    health: ["netsec", "global", "health"] as const,
    systemStatus: ["netsec", "global", "system-status"] as const,
    runtimeConfig: ["netsec", "global", "runtime-config"] as const,
    modelProvider: ["netsec", "global", "model-provider"] as const,
    modelCapabilities: ["netsec", "global", "model-capabilities"] as const,
    mcpConnectors: ["netsec", "global", "mcp-connectors"] as const,
    agentFramework: ["netsec", "global", "agent-framework"] as const,
    engagements: ["netsec", "global", "engagements"] as const,
    missions: ["netsec", "global", "missions"] as const,
    conversations: ["netsec", "global", "agent-conversations"] as const,
    passiveTools: ["netsec", "global", "tools", "passive"] as const,
    webTools: ["netsec", "global", "tools", "web"] as const,
    toolInventory: ["netsec", "global", "tools", "inventory"] as const,
    knowledgeCatalog: ["netsec", "global", "knowledge", "catalog"] as const,
    knowledgeIndexRuns: ["netsec", "global", "knowledge", "index-runs"] as const,
    knowledgeDocuments: ["netsec", "global", "knowledge", "documents"] as const,
    knowledgeReconciliation: ["netsec", "global", "knowledge", "reconciliation"] as const,
    knowledgeObjectGcPreview: (minimumAgeSeconds = 86400) =>
      ["netsec", "global", "knowledge", "object-gc-preview", minimumAgeSeconds] as const,
    knowledgeDocument: (documentId: string) => ["netsec", "global", "knowledge", "documents", documentId] as const,
    knowledgeGraph: (sourceId = "") => ["netsec", "global", "knowledge", "graph", sourceId] as const,
    knowledgeGraphCandidates: (sourceId = "", status = "") =>
      ["netsec", "global", "knowledge", "graph-candidates", sourceId, status] as const,
    knowledgeEvaluations: ["netsec", "global", "knowledge", "evaluations"] as const,
    skills: ["netsec", "global", "skills", "approved"] as const,
    skillDrafts: ["netsec", "global", "skills", "drafts"] as const,
  },
  engagement: {
    root: (engagementId: string) => ["netsec", "engagement", engagementId] as const,
    conversations: (engagementId: string) => ["netsec", "engagement", engagementId, "agent-conversations"] as const,
    missions: (engagementId: string) => ["netsec", "engagement", engagementId, "missions"] as const,
    assets: (engagementId: string) => ["netsec", "engagement", engagementId, "assets"] as const,
    flow: (engagementId: string) => ["netsec", "engagement", engagementId, "flow"] as const,
    webAssessment: (engagementId: string) => ["netsec", "engagement", engagementId, "web-assessment"] as const,
    assetGraph: (engagementId: string) => ["netsec", "engagement", engagementId, "asset-graph"] as const,
    evidence: (engagementId: string) => ["netsec", "engagement", engagementId, "evidence"] as const,
    obligations: (engagementId: string) =>
      ["netsec", "engagement", engagementId, "obligations"] as const,
    frameworkState: (engagementId: string) => ["netsec", "engagement", engagementId, "agent-framework-state"] as const,
    frameworkRuns: (engagementId: string) => ["netsec", "engagement", engagementId, "agent-framework-runs"] as const,
    readiness: (engagementId: string) => ["netsec", "engagement", engagementId, "readiness"] as const,
    runtime: (engagementId: string) => ["netsec", "engagement", engagementId, "runtime"] as const,
    runtimeSessionCockpit: (engagementId: string, sessionId: string, taskId = "") =>
      ["netsec", "engagement", engagementId, "runtime", "sessions", sessionId, "cockpit", taskId] as const,
    runtimeDispatchJobs: (engagementId: string) => ["netsec", "engagement", engagementId, "runtime-dispatch-jobs"] as const,
    runtimeWorkerPool: (engagementId: string) => ["netsec", "engagement", engagementId, "runtime-worker-pool"] as const,
    runtimeWorkerPoolRunners: (engagementId: string) => ["netsec", "engagement", engagementId, "runtime-worker-pool-runners"] as const,
    conversationMemory: (engagementId: string) => ["netsec", "engagement", engagementId, "conversation-memory"] as const,
    conformance: (engagementId: string) => ["netsec", "engagement", engagementId, "conformance"] as const,
    hostEvidenceSyncs: (engagementId: string) => ["netsec", "engagement", engagementId, "host-evidence-syncs"] as const,
    hostRuns: (engagementId: string) => ["netsec", "engagement", engagementId, "host-runs"] as const,
    events: (engagementId: string) => ["netsec", "engagement", engagementId, "events"] as const,
    agentActions: (engagementId: string) => ["netsec", "engagement", engagementId, "agent-actions"] as const,
    report: (engagementId: string, language: string) =>
      ["netsec", "engagement", engagementId, "report", language] as const,
    reportLifecycle: (engagementId: string, responseLanguage = "en-US", reportKind = "results") =>
      ["netsec", "engagement", engagementId, "reports", "lifecycle", responseLanguage, reportKind] as const,
    operatorIntake: (engagementId: string) => ["netsec", "engagement", engagementId, "operator-intake"] as const,
    skillSelection: (engagementId: string) => ["netsec", "engagement", engagementId, "skill-selection"] as const,
    quotas: (engagementId: string) => ["netsec", "engagement", engagementId, "quotas"] as const,
  },
  mission: {
    root: (missionId: string) => ["netsec", "mission", missionId] as const,
    detail: (missionId: string) => ["netsec", "mission", missionId, "detail"] as const,
    report: (missionId: string, conversationId: string, language: string) =>
      ["netsec", "mission", missionId, "conversation", conversationId, "report", language] as const,
    reportLifecycle: (missionId: string, conversationId: string, responseLanguage = "en-US", reportKind = "results") =>
      ["netsec", "mission", missionId, "conversation", conversationId, "reports", "lifecycle", responseLanguage, reportKind] as const,
    skillSelection: (missionId: string, conversationId = "") =>
      ["netsec", "mission", missionId, "conversation", conversationId, "skill-selection"] as const,
    knowledgeSelection: (missionId: string, conversationId = "") =>
      ["netsec", "mission", missionId, "conversation", conversationId, "knowledge-selection"] as const,
  },
  conversation: {
    root: (conversationId: string) => ["netsec", "conversation", conversationId] as const,
    timeline: (conversationId: string) => ["netsec", "conversation", conversationId, "timeline"] as const,
    actionRequests: (conversationId: string) => ["netsec", "conversation", conversationId, "action-requests"] as const,
  },
};

export const netsecQueryKeys = {
  global: {
    root: ["netsec", "global"] as const,
    health: ["netsec", "global", "health"] as const,
    systemStatus: ["netsec", "global", "system-status"] as const,
    runtimeConfig: ["netsec", "global", "runtime-config"] as const,
    runtimePolicy: ["netsec", "global", "runtime-policy"] as const,
    runtimeNotifications: ["netsec", "global", "runtime-notifications"] as const,
    modelProvider: ["netsec", "global", "model-provider"] as const,
    modelCapabilities: ["netsec", "global", "model-capabilities"] as const,
    runtimeV3ModelRoles: ["netsec", "global", "runtime-v3-model-roles"] as const,
    mcpConnectors: ["netsec", "global", "mcp-connectors"] as const,
    operatorEnvironmentProfiles: ["netsec", "global", "operator", "environment-profiles"] as const,
    operatorEnvironmentExecutables: (profileId: string, query = "") =>
      ["netsec", "global", "operator", "environment-executables", profileId, query] as const,
    operatorExternalCliTools: ["netsec", "global", "operator", "external-cli-tools"] as const,
    toolInventory: ["netsec", "global", "tools", "inventory"] as const,
    knowledgeCatalog: ["netsec", "global", "knowledge", "catalog"] as const,
    knowledgeIndexRuns: ["netsec", "global", "knowledge", "index-runs"] as const,
    knowledgeDocuments: ["netsec", "global", "knowledge", "documents"] as const,
    knowledgeReconciliation: ["netsec", "global", "knowledge", "reconciliation"] as const,
    knowledgeObjectGcPreview: (minimumAgeSeconds = 86400) =>
      ["netsec", "global", "knowledge", "object-gc-preview", minimumAgeSeconds] as const,
    knowledgeDocument: (documentId: string) =>
      ["netsec", "global", "knowledge", "documents", documentId] as const,
    knowledgeGraph: (sourceId = "") =>
      ["netsec", "global", "knowledge", "graph", sourceId] as const,
    knowledgeGraphCandidates: (sourceId = "", status = "") =>
      ["netsec", "global", "knowledge", "graph-candidates", sourceId, status] as const,
    knowledgeEvaluations: ["netsec", "global", "knowledge", "evaluations"] as const,
    skills: ["netsec", "global", "skills", "approved"] as const,
  },
} as const;

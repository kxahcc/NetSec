import { useMemo } from "react";

import {
  DEFAULT_QUOTAS,
  artifactKindCounts,
  evidenceStageCounts,
  hostStageProgressSummary,
  isDirectHostAsset,
  objectValue,
} from "../app-support";
import type {
  AgentContextResponse,
  AgentRuntimeSnapshot,
  AgentToolCapabilityCatalog,
  Asset,
  ConversationMemorySnapshot,
  EngagementSummary,
  EvidenceReference,
  HostRunEvidenceSyncListResponse,
  HostRunEvidenceSyncResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostStageFrameworkStateResponse,
  MCPConnectorConfigResponse,
  ModelAgentRole,
  ModelProviderStatus,
  QuotaStateResponse,
  RoleModelProviderStatus,
  ToolAvailability,
  WebAssessmentResponse,
} from "../types";

export function useConsoleDerivedState({
  assets,
  selectedAssetIds,
  engagements,
  currentEngagementId,
  quotaState,
  roleProfiles,
  selectedModelRole,
  mcpConnectorConfig,
  selectedMcpConnectorId,
  selectedMcpToolName,
  modelProvider,
  hostRuns,
  selectedHostRunId,
  hostStageState,
  evidenceRefs,
  hostEvidenceSyncs,
  selectedHostEvidenceSyncId,
  selectedHostEvidenceSyncDetail,
  hostRunRecovery,
  hostEvidenceArtifactSearch,
  hostEvidenceArtifactScope,
  webAssessment,
  agentToolCatalog,
  agentContext,
  agentRuntime,
  selectedRuntimeTaskId,
  selectedRuntimeSessionId,
  conversationMemory,
  selectedMemoryId,
  passiveTools,
  webTools,
}: {
  assets: Asset[];
  selectedAssetIds: string[];
  engagements: EngagementSummary[];
  currentEngagementId: string;
  quotaState: QuotaStateResponse | null;
  roleProfiles: RoleModelProviderStatus[];
  selectedModelRole: ModelAgentRole;
  mcpConnectorConfig: MCPConnectorConfigResponse | null;
  selectedMcpConnectorId: string;
  selectedMcpToolName: string;
  modelProvider: ModelProviderStatus | null;
  hostRuns: HostRunRecord[];
  selectedHostRunId: string;
  hostStageState: HostStageFrameworkStateResponse | null;
  evidenceRefs: EvidenceReference[];
  hostEvidenceSyncs: HostRunEvidenceSyncListResponse["syncs"];
  selectedHostEvidenceSyncId: string;
  selectedHostEvidenceSyncDetail: HostRunEvidenceSyncResponse | null;
  hostRunRecovery: HostRunRecoveryResponse | null;
  hostEvidenceArtifactSearch: string;
  hostEvidenceArtifactScope: "all" | "raw" | "support";
  webAssessment: WebAssessmentResponse | null;
  agentToolCatalog: AgentToolCapabilityCatalog | null;
  agentContext: AgentContextResponse | null;
  agentRuntime: AgentRuntimeSnapshot | null;
  selectedRuntimeTaskId: string;
  selectedRuntimeSessionId: string;
  conversationMemory: ConversationMemorySnapshot | null;
  selectedMemoryId: string;
  passiveTools: ToolAvailability[];
  webTools: ToolAvailability[];
}) {
  const selectedAssets = useMemo(
    () => assets.filter((asset) => selectedAssetIds.includes(asset.asset_id)),
    [assets, selectedAssetIds],
  );
  const activeEngagement = useMemo(
    () => engagements.find((engagement) => engagement.engagement_id === currentEngagementId) || null,
    [engagements, currentEngagementId],
  );
  const displayedQuotas = quotaState?.active_quotas || activeEngagement?.scope_snapshot?.quotas || DEFAULT_QUOTAS;
  const baselineQuotas = quotaState?.baseline_quotas || activeEngagement?.scope_snapshot?.quotas || DEFAULT_QUOTAS;
  const selectedRoleProfile = useMemo(
    () => roleProfiles.find((profile) => profile.role === selectedModelRole) || null,
    [roleProfiles, selectedModelRole],
  );
  const mcpConnectors = useMemo(() => mcpConnectorConfig?.connectors || [], [mcpConnectorConfig]);
  const mcpToolSchemas = useMemo(() => mcpConnectorConfig?.tool_schemas || [], [mcpConnectorConfig]);
  const mcpMetrics = mcpConnectorConfig?.metrics || {};
  const selectedMcpConnector = useMemo(
    () => mcpConnectors.find((connector) => connector.server_id === selectedMcpConnectorId) || null,
    [mcpConnectors, selectedMcpConnectorId],
  );
  const selectedMcpToolSchema = useMemo(
    () =>
      mcpToolSchemas.find(
        (schema) => schema.server_id === selectedMcpConnectorId && schema.tool_name === selectedMcpToolName,
      ) || null,
    [mcpToolSchemas, selectedMcpConnectorId, selectedMcpToolName],
  );
  const hostModelProfile = useMemo(
    () => roleProfiles.find((profile) => profile.role === "host_pentest") || null,
    [roleProfiles],
  );
  const hostModelReady = Boolean(hostModelProfile?.configured || modelProvider?.configured);
  const selectedHostRun = useMemo(
    () => hostRuns.find((run) => run.run_id === selectedHostRunId) || null,
    [hostRuns, selectedHostRunId],
  );
  const selectedHostActionGateIds = useMemo(
    () => hostStageState?.state?.pending_gate_ids || [],
    [hostStageState],
  );
  const evidenceCounts = useMemo(() => evidenceStageCounts(evidenceRefs), [evidenceRefs]);
  const latestHostEvidenceSync = useMemo(() => hostEvidenceSyncs[0] || null, [hostEvidenceSyncs]);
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
  const assessedAssetIds = useMemo(() => new Set(webAssessment?.asset_ids || []), [webAssessment]);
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
    () => agentRuntime?.tasks?.find((task) => task.task_id === selectedRuntimeTaskId) || null,
    [agentRuntime, selectedRuntimeTaskId],
  );
  const selectedRuntimeSession = useMemo(
    () => agentRuntime?.sessions?.find((session) => session.session_id === selectedRuntimeSessionId) || null,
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
      conversationMemory?.items?.find((item) => item.memory_id === selectedMemoryId) ||
      conversationMemory?.retained_items?.find((item) => item.memory_id === selectedMemoryId) ||
      null,
    [conversationMemory, selectedMemoryId],
  );

  return {
    selectedAssets,
    activeEngagement,
    displayedQuotas,
    baselineQuotas,
    selectedRoleProfile,
    mcpConnectors,
    mcpToolSchemas,
    mcpMetrics,
    selectedMcpConnector,
    selectedMcpToolSchema,
    hostModelProfile,
    hostModelReady,
    selectedHostRun,
    selectedHostActionGateIds,
    evidenceCounts,
    latestHostEvidenceSync,
    hostEvidenceSyncsForSelectedRun,
    selectedHostEvidenceSync,
    selectedHostEvidenceSyncRecord,
    selectedHostEvidenceArtifactCounts,
    selectedHostEvidenceArtifactRefs,
    selectedHostEvidenceRecovery,
    selectedHostEvidenceArtifacts,
    missingPassiveTools,
    missingWebTools,
    assessedAssetIds,
    selectedPendingApproval,
    selectedMissingAssessment,
    selectedReadyForHandoff,
    activeAgentToolCatalog,
    selectedRuntimeTask,
    selectedRuntimeSession,
    selectedRuntimeSessionTaskId,
    selectedRuntimeTaskMetadata,
    selectedRuntimeTaskHostProgress,
    selectedMemoryItem,
  };
}

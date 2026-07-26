import { useState } from "react";

import type {
  AgentActionRetryPreviewResponse,
  AgentContextResponse,
  AgentProposalEvaluationResponse,
  AgentRuntimeDispatchLoopResponse,
  AgentRuntimeDispatchResponse,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeTaskExecutionEnvelopeResponse,
  AgentRuntimeWorkerPoolTickResponse,
  AgentToolCapabilityCatalog,
  AgentToolLoopHistoryResponse,
  EngagementAgentGraphRunResponse,
  EngagementKnowledgeOnlineSearchResponse,
  FlowEvalResponse,
  HostRunEvidenceSyncResponse,
  HostRunRecoveryResponse,
  HostStageFrameworkStateResponse,
  HostStageMaterializeResponse,
  HostStageRunResponse,
  KnowledgeSearchHit,
  MCPConnectorProbeResponse,
  MCPExternalToolCallResponse,
  ModelProviderCheckResponse,
  OperatorIntakePlan,
  SkillRecommendation,
  ToolResourceReadResponse,
  WebSurfaceProbeResponse,
  WorkerPoolServicePreflightSummary,
} from "../types";

/**
 * UI-only operation results and selections.
 *
 * Authoritative API resources deliberately do not live here. They are owned by
 * TanStack Query in useConsoleQueryState so a server resource has one cache and
 * one invalidation path.
 */
export function useConsoleEphemeralState() {
  const [modelProviderCheck, setModelProviderCheck] = useState<ModelProviderCheckResponse | null>(null);
  const [mcpProbeResult, setMcpProbeResult] = useState<MCPConnectorProbeResponse | null>(null);
  const [mcpToolCallResult, setMcpToolCallResult] = useState<MCPExternalToolCallResponse | null>(null);
  const [operatorIntakePlan, setOperatorIntakePlan] = useState<OperatorIntakePlan | null>(null);
  const [selectedAssetIds, setSelectedAssetIds] = useState<string[]>([]);
  const [lastWebProbe, setLastWebProbe] = useState<WebSurfaceProbeResponse | null>(null);
  const [flowEval, setFlowEval] = useState<FlowEvalResponse | null>(null);
  const [lastAgentFrameworkRun, setLastAgentFrameworkRun] = useState<EngagementAgentGraphRunResponse | null>(null);
  const [agentContext, setAgentContext] = useState<AgentContextResponse | null>(null);
  const [agentToolCatalog, setAgentToolCatalog] = useState<AgentToolCapabilityCatalog | null>(null);
  const [resourceReadResult, setResourceReadResult] = useState<ToolResourceReadResponse | null>(null);
  const [lastRuntimeDispatch, setLastRuntimeDispatch] = useState<AgentRuntimeDispatchResponse | null>(null);
  const [lastRuntimeDispatchLoop, setLastRuntimeDispatchLoop] = useState<AgentRuntimeDispatchLoopResponse | null>(null);
  const [lastRuntimeWorkerPoolTick, setLastRuntimeWorkerPoolTick] = useState<AgentRuntimeWorkerPoolTickResponse | null>(null);
  const [workerPoolServicePreflight, setWorkerPoolServicePreflight] = useState<WorkerPoolServicePreflightSummary | null>(null);
  const [runtimeSessionCockpit, setRuntimeSessionCockpit] = useState<AgentRuntimeSessionCockpitResponse | null>(null);
  const [proposalEvaluation, setProposalEvaluation] = useState<AgentProposalEvaluationResponse | null>(null);
  const [selectedHostEvidenceSyncDetail, setSelectedHostEvidenceSyncDetail] = useState<HostRunEvidenceSyncResponse | null>(null);
  const [hostRunRecovery, setHostRunRecovery] = useState<HostRunRecoveryResponse | null>(null);
  const [hostStageState, setHostStageState] = useState<HostStageFrameworkStateResponse | null>(null);
  const [lastHostStageMaterialize, setLastHostStageMaterialize] = useState<HostStageMaterializeResponse | null>(null);
  const [lastHostStageRun, setLastHostStageRun] = useState<HostStageRunResponse | null>(null);
  const [lastRuntimeTaskExecutionEnvelope, setLastRuntimeTaskExecutionEnvelope] = useState<AgentRuntimeTaskExecutionEnvelopeResponse | null>(null);
  const [lastRuntimeTaskToolLoop, setLastRuntimeTaskToolLoop] = useState<AgentToolLoopHistoryResponse | null>(null);
  const [agentActionRetryPreview, setAgentActionRetryPreview] = useState<AgentActionRetryPreviewResponse | null>(null);
  const [knowledgeHits, setKnowledgeHits] = useState<KnowledgeSearchHit[]>([]);
  const [lastOnlineSearch, setLastOnlineSearch] = useState<EngagementKnowledgeOnlineSearchResponse | null>(null);
  const [skillRecommendations, setSkillRecommendations] = useState<SkillRecommendation[]>([]);

  function resetEphemeralWorkspace() {
    setSelectedAssetIds([]);
    setOperatorIntakePlan(null);
    setLastWebProbe(null);
    setFlowEval(null);
    setLastAgentFrameworkRun(null);
    setAgentContext(null);
    setAgentToolCatalog(null);
    setResourceReadResult(null);
    setLastRuntimeDispatch(null);
    setLastRuntimeDispatchLoop(null);
    setLastRuntimeWorkerPoolTick(null);
    setWorkerPoolServicePreflight(null);
    setRuntimeSessionCockpit(null);
    setProposalEvaluation(null);
    setSelectedHostEvidenceSyncDetail(null);
    setHostRunRecovery(null);
    setHostStageState(null);
    setLastHostStageMaterialize(null);
    setLastHostStageRun(null);
    setLastRuntimeTaskExecutionEnvelope(null);
    setLastRuntimeTaskToolLoop(null);
    setAgentActionRetryPreview(null);
    setKnowledgeHits([]);
    setLastOnlineSearch(null);
    setSkillRecommendations([]);
  }

  return {
    modelProviderCheck,
    setModelProviderCheck,
    mcpProbeResult,
    setMcpProbeResult,
    mcpToolCallResult,
    setMcpToolCallResult,
    operatorIntakePlan,
    setOperatorIntakePlan,
    selectedAssetIds,
    setSelectedAssetIds,
    lastWebProbe,
    setLastWebProbe,
    flowEval,
    setFlowEval,
    lastAgentFrameworkRun,
    setLastAgentFrameworkRun,
    agentContext,
    setAgentContext,
    agentToolCatalog,
    setAgentToolCatalog,
    resourceReadResult,
    setResourceReadResult,
    lastRuntimeDispatch,
    setLastRuntimeDispatch,
    lastRuntimeDispatchLoop,
    setLastRuntimeDispatchLoop,
    lastRuntimeWorkerPoolTick,
    setLastRuntimeWorkerPoolTick,
    workerPoolServicePreflight,
    setWorkerPoolServicePreflight,
    runtimeSessionCockpit,
    setRuntimeSessionCockpit,
    proposalEvaluation,
    setProposalEvaluation,
    selectedHostEvidenceSyncDetail,
    setSelectedHostEvidenceSyncDetail,
    hostRunRecovery,
    setHostRunRecovery,
    hostStageState,
    setHostStageState,
    lastHostStageMaterialize,
    setLastHostStageMaterialize,
    lastHostStageRun,
    setLastHostStageRun,
    lastRuntimeTaskExecutionEnvelope,
    setLastRuntimeTaskExecutionEnvelope,
    lastRuntimeTaskToolLoop,
    setLastRuntimeTaskToolLoop,
    agentActionRetryPreview,
    setAgentActionRetryPreview,
    knowledgeHits,
    setKnowledgeHits,
    lastOnlineSearch,
    setLastOnlineSearch,
    skillRecommendations,
    setSkillRecommendations,
    resetEphemeralWorkspace,
  };
}

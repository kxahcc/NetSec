import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { buildConversationMemoryQuery } from "./requestBuilders";
import { compact } from "../ui-format";
import { csv, splitListText } from "../app-support";
import type {
  AgentContextResponse,
  AgentProposalEvaluationResponse,
  AgentToolCapabilityCatalog,
  ConversationMemoryItem,
  ConversationMemoryMutationResponse,
  ConversationMemoryQuery,
  ConversationMemorySnapshot,
  FlowEvalResponse,
  FlowStateResponse,
  ToolResourceReadResponse,
} from "../types";

type Localized = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

type ProposalForm = {
  toolGroup: string;
  toolName: string;
  targetValue: string;
  intendedTransition: string;
  riskTags: string;
  claimLevel: string;
  requiresTargetFacingExecution: boolean;
  usesCredentials: boolean;
  mayCreateImpact: boolean;
  scopeExpansionRequested: boolean;
};

type MemoryForm = {
  agentRole: NonNullable<ConversationMemoryQuery["agent_role"]>;
  query: string;
  tags: string;
  maxItems: string;
  maxMemoryTokens: string;
  includeDeferred: boolean;
  label: string;
  note: string;
  priorityOverride: string;
  pin: boolean;
};

type EngagementForm = {
  rootDomains: string;
  riskMode: string;
};

type AssetForm = {
  assetType: string;
  value: string;
};

type ProbeForm = {
  includeKatana: boolean;
  includeNucleiSafe: boolean;
  includeNaabu: boolean;
  includeNmap: boolean;
};

export function useAgentSupportActions({
  L,
  currentEngagementId,
  selectedMissionId,
  selectedConversationId,
  selectedGraphRunId,
  selectedHostRunId,
  selectedAssetIds,
  selectedMemoryItem,
  agentAutonomyOverride,
  responseLanguage,
  proposalForm,
  memoryForm,
  engagementForm,
  assetForm,
  probeForm,
  flowState,
  setAgentContext,
  setAgentToolCatalog,
  setAgentContextNotice,
  setResourceReadBusyUri,
  setResourceReadResult,
  setProposalEvaluation,
  setSelectedMemoryId,
  setMemoryForm,
  setConversationMemory,
  setMemoryNotice,
  setFlowEval,
  setNotice,
  refreshEngagement,
}: {
  L: Localized;
  currentEngagementId: string;
  selectedMissionId: string;
  selectedConversationId: string;
  selectedGraphRunId: string;
  selectedHostRunId: string;
  selectedAssetIds: string[];
  selectedMemoryItem: ConversationMemoryItem | null;
  agentAutonomyOverride: string;
  responseLanguage: string;
  proposalForm: ProposalForm;
  memoryForm: MemoryForm;
  engagementForm: EngagementForm;
  assetForm: AssetForm;
  probeForm: ProbeForm;
  flowState: FlowStateResponse | null;
  setAgentContext: Dispatch<SetStateAction<AgentContextResponse | null>>;
  setAgentToolCatalog: Dispatch<SetStateAction<AgentToolCapabilityCatalog | null>>;
  setAgentContextNotice: Dispatch<SetStateAction<string>>;
  setResourceReadBusyUri: Dispatch<SetStateAction<string>>;
  setResourceReadResult: Dispatch<SetStateAction<ToolResourceReadResponse | null>>;
  setProposalEvaluation: Dispatch<SetStateAction<AgentProposalEvaluationResponse | null>>;
  setSelectedMemoryId: Dispatch<SetStateAction<string>>;
  setMemoryForm: Dispatch<SetStateAction<MemoryForm>>;
  setConversationMemory: Dispatch<SetStateAction<ConversationMemorySnapshot | null>>;
  setMemoryNotice: Dispatch<SetStateAction<string>>;
  setFlowEval: Dispatch<SetStateAction<FlowEvalResponse | null>>;
  setNotice: Dispatch<SetStateAction<string>>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean }) => Promise<void>;
}) {
  async function loadAgentGuidanceContext() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.agentContext(currentEngagementId, {
      agent_role: selectedHostRunId ? "host_pentest" : "auto",
      mission_id: selectedMissionId,
      conversation_id: selectedConversationId,
      graph_run_id: selectedGraphRunId,
      asset_ids: selectedAssetIds,
      host_run_id: selectedHostRunId || null,
      explicit_goal: selectedHostRunId
        ? "Inspect the current Host Agent autonomy context and recovery/proof-loop guidance."
        : "Inspect the current Web/Supervisor autonomy context and next-stage guidance.",
      autonomy_mode_override: agentAutonomyOverride === "auto" ? null : agentAutonomyOverride,
      max_knowledge_hits: 5,
      max_skill_recommendations: 5,
      response_language: responseLanguage,
    })) as AgentContextResponse;
    setAgentContext(payload);
    setAgentToolCatalog(payload.tool_catalog);
    setAgentContextNotice(
      L("generated.contextLoadedWithKnowledgeSkillsToolCatalogAndEvidenceRequirements", { value1: payload.agent_role }),
    );
  }

  async function readAgentResource(
    uri: string,
    mode: "head" | "tail" | "range" | "grep" | "jsonpath" | "full" = "head",
  ) {
    if (!currentEngagementId || !uri) {
      return;
    }
    setResourceReadBusyUri(`${mode}:${uri}`);
    try {
      const payload = (await api.readAgentResource(currentEngagementId, {
        actor_id: "operator",
        uri,
        mode,
        line_count: mode === "tail" ? 80 : 60,
        max_chars: 9000,
        reason: `web console inspect ${mode} slice for Agent context evidence`,
      })) as ToolResourceReadResponse;
      setResourceReadResult(payload);
      setAgentContextNotice(
        L("generated.resourceBytes", { value1: payload.status, value2: mode, value3: compact(uri, 54), value4: payload.returned_line_start || "-", value5: payload.returned_line_end || "-", value6: payload.byte_count }),
      );
    } finally {
      setResourceReadBusyUri("");
    }
  }

  async function inspectAgentToolCatalog() {
    const request = {
      agent_role: selectedHostRunId ? "host_pentest" : "auto",
      asset_ids: selectedAssetIds,
      host_run_id: selectedHostRunId || null,
      autonomy_mode_override: agentAutonomyOverride === "auto" ? null : agentAutonomyOverride,
      max_tools: 32,
      include_hidden: false,
      include_unregistered: true,
    };
    const payload = currentEngagementId
      ? ((await api.inspectEngagementAgentTools(currentEngagementId, request)) as AgentToolCapabilityCatalog)
      : ((await api.inspectAgentTools({
          ...request,
          current_phase: flowState?.current_phase || "report",
        })) as AgentToolCapabilityCatalog);
    setAgentToolCatalog(payload);
    const gatedCount = payload.gated_tools?.length || 0;
    setAgentContextNotice(
      L("generated.toolCatalogRefreshedCallableGatedMissing", { value1: payload.callable_tools.length, value2: gatedCount, value3: payload.unavailable_tools.length }),
    );
  }

  async function evaluateAgentProposal() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.evaluateAgentProposal(currentEngagementId, {
      agent_role: selectedHostRunId ? "host_pentest" : "auto",
      asset_ids: selectedAssetIds,
      host_run_id: selectedHostRunId || null,
      autonomy_mode_override: agentAutonomyOverride === "auto" ? null : agentAutonomyOverride,
      description: `Operator pre-flight: ${proposalForm.toolName || proposalForm.toolGroup || "proposed action"}`,
      tool_group: proposalForm.toolGroup,
      tool_name: proposalForm.toolName || null,
      target_asset_id: selectedAssetIds.length === 1 ? selectedAssetIds[0] : null,
      target_value: proposalForm.targetValue || null,
      intended_transition: proposalForm.intendedTransition || null,
      risk_tags: csv(proposalForm.riskTags),
      evidence_refs: [],
      requires_target_facing_execution: proposalForm.requiresTargetFacingExecution,
      uses_credentials: proposalForm.usesCredentials,
      may_create_impact: proposalForm.mayCreateImpact,
      scope_expansion_requested: proposalForm.scopeExpansionRequested,
      claim_level: proposalForm.claimLevel,
    })) as AgentProposalEvaluationResponse;
    setProposalEvaluation(payload);
    setAgentContextNotice(
      L("generated.proposal.d7864cdb", { value1: payload.decision, value2: payload.action_cue, value3: payload.autonomy_mode, value4: compact(payload.agent_context_fingerprint, 16) }),
    );
  }

  function selectMemoryItem(item: ConversationMemoryItem) {
    setSelectedMemoryId(item.memory_id);
    setMemoryForm((current) => ({
      ...current,
      note: item.summary,
      label: item.priority === "pinned" ? "pinned_memory" : item.priority === "hot" ? "hot_memory" : current.label,
    }));
    setMemoryNotice(
      L("generated.loadedIntoTheMemoryEditor", { value1: compact(item.memory_id, 24) }),
    );
  }

  async function queryConversationMemory() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.queryConversationMemory(
      currentEngagementId,
      buildConversationMemoryQuery({
        form: memoryForm,
        selectedMissionId,
        selectedConversationId,
        selectedGraphRunId,
        selectedAssetIds,
        selectedHostRunId,
      }),
    )) as ConversationMemorySnapshot;
    setConversationMemory(payload);
    setMemoryNotice(
      L("generated.memoryQueryReturnedRetainedItemSDeferred", { value1: payload.metrics.retained_item_count || 0, value2: payload.metrics.deferred_item_count || 0 }),
    );
    setNotice(L("generated.conversationMemoryRefreshed"));
  }

  async function annotateConversationMemory() {
    if (!currentEngagementId || !selectedMemoryItem) {
      throw new Error("Select a conversation memory item first.");
    }
    const body = {
      source_memory_id: selectedMemoryItem.memory_id,
      source_event_id: selectedMemoryItem.source_event_id,
      actor_id: "operator",
      label: memoryForm.label.trim() || "operator_note",
      note: memoryForm.note.trim(),
      priority_override: memoryForm.priorityOverride || null,
      pin: memoryForm.pin,
      tags: splitListText(memoryForm.tags),
    } as const;
    const payload = (await api.annotateConversationMemory(currentEngagementId, body)) as ConversationMemoryMutationResponse;
    setConversationMemory(payload.snapshot);
    setMemoryNotice(
      L("generated.annotatedAs", { value1: compact(payload.annotation.source_memory_id, 24), value2: payload.annotation.label }),
    );
    setNotice(
      L("generated.conversationMemoryAnnotatedFor", { value1: selectedMemoryItem.memory_id }),
    );
    await refreshEngagement(currentEngagementId);
  }

  async function refreshConversationMemory() {
    if (!currentEngagementId) {
      return;
    }
    const payload = (await api.queryConversationMemory(
      currentEngagementId,
      buildConversationMemoryQuery({
        form: memoryForm,
        selectedMissionId,
        selectedConversationId,
        selectedGraphRunId,
        selectedAssetIds,
        selectedHostRunId,
      }),
    )) as ConversationMemorySnapshot;
    setConversationMemory(payload);
    setMemoryNotice(
      L("generated.conversationMemoryRefreshedRetainedItemS", { value1: payload.metrics.retained_item_count || 0 }),
    );
  }

  async function runOfflineFlowEval() {
    const rootDomain = csv(engagementForm.rootDomains)[0] || "example.test";
    const subdomains = assetForm.assetType === "subdomain" && assetForm.value.trim() ? [assetForm.value.trim()] : [];
    const payload = (await api.runFlowEval({
      scenario: "domain_to_host_handoff_dry_run",
      root_domain: rootDomain,
      discovered_subdomains: subdomains,
      risk_mode: engagementForm.riskMode,
      include_katana: probeForm.includeKatana,
      include_nuclei_safe: probeForm.includeNucleiSafe,
      include_naabu: probeForm.includeNaabu,
      include_nmap: probeForm.includeNmap,
    })) as FlowEvalResponse;
    setFlowEval(payload);
    setNotice(
      L("generated.offlineFlowEvalStepSAssertionS", { value1: payload.status, value2: payload.metrics.step_count || 0, value3: payload.metrics.assertion_count || 0 }),
    );
  }

  return {
    loadAgentGuidanceContext,
    readAgentResource,
    inspectAgentToolCatalog,
    evaluateAgentProposal,
    selectMemoryItem,
    queryConversationMemory,
    annotateConversationMemory,
    refreshConversationMemory,
    runOfflineFlowEval,
  };
}

import { useEffect, useRef, useState } from "react";

import { getApiBase } from "../api";
import {
  DEFAULT_QUOTAS,
  quotaFormFrom,
  readStoredBlankConversationIntent,
  readStoredConversationId,
  readStoredRuntimeSessionId,
  readStoredEngagementId,
  writeStoredBlankConversationIntent,
} from "../app-support";
import type {
  ConversationMemoryQuery,
  KnowledgeSourceDiffResponse,
  KnowledgeSourceVersionRecord,
  LayeredQuotas,
  ModelAgentRole,
} from "../types";

const REPORT_SCOPE_STORAGE_KEY = "netsec.v2.reportScope";

export function useConsoleLocalState({
  t,
}: {
  t: (key: string) => string;
}) {
  const [apiBase, setApiBaseState] = useState(() => getApiBase());
  const [apiBaseDraft, setApiBaseDraft] = useState(() => getApiBase());
  const [selectedModelRole, setSelectedModelRole] = useState<ModelAgentRole>("host_pentest");
  const [selectedMcpConnectorId, setSelectedMcpConnectorId] = useState("");
  const [selectedMcpToolName, setSelectedMcpToolName] = useState("");
  const [blankConversationIntent, setBlankConversationIntent] = useState(readStoredBlankConversationIntent);
  // Async refreshes can outlive an intentional task switch.  Keep a mutable
  // generation so those stale responses can be ignored before they write
  // selection state back into the console.
  const selectionGenerationRef = useRef(0);
  const advanceSelectionGeneration = () => {
    selectionGenerationRef.current += 1;
    return selectionGenerationRef.current;
  };
  const [currentEngagementId, setCurrentEngagementId] = useState(() =>
    blankConversationIntent ? "" : readStoredEngagementId(),
  );
  const [selectedMissionId, setSelectedMissionId] = useState("");
  const [selectedConversationId, setSelectedConversationId] = useState(() =>
    blankConversationIntent ? "" : readStoredConversationId(),
  );
  const [reportScope, setReportScope] = useState<"mission" | "engagement">(
    () => (window.localStorage.getItem(REPORT_SCOPE_STORAGE_KEY) as "mission" | "engagement") || "mission",
  );
  useEffect(() => {
    window.localStorage.setItem(REPORT_SCOPE_STORAGE_KEY, reportScope);
  }, [reportScope]);
  useEffect(() => {
    // The project/mission selection is not persisted together with reportScope.
    // On reload the console can restore a project while retaining the old
    // "mission" scope, which suppresses the report-version query entirely.
    if (reportScope === "mission" && !selectedMissionId) {
      setReportScope("engagement");
    }
  }, [reportScope, selectedMissionId]);
  useEffect(() => {
    writeStoredBlankConversationIntent(blankConversationIntent);
  }, [blankConversationIntent]);

  const [taskCenterProjectFilter, setTaskCenterProjectFilter] = useState("all");
  const [notice, setNotice] = useState(() => t("notice.ready"));
  const [knowledgeNotice, setKnowledgeNotice] = useState(() => t("notice.knowledge"));
  // The library is self-describing. Reserve this transient notice for an
  // operator action instead of showing a stale recommendation at page load.
  const [skillNotice, setSkillNotice] = useState("");
  const [handoffPreview, setHandoffPreview] = useState<string>(() => t("notice.handoff"));
  const [busy, setBusy] = useState(false);

  const [intakeForm, setIntakeForm] = useState({
    message: "",
    explicitTargets: [] as string[],
    engagementId: "",
    preferredStartPhase: "auto",
    riskMode: "open_mode",
    autonomyMode: "auto",
    skillMode: "auto",
    knowledgeEnabled: true,
    useContextCache: true,
    seedCandidateAssets: true,
  });
  const [operatorIntakeNotice, setOperatorIntakeNotice] = useState(() => t("notice.intake"));

  const [engagementForm, setEngagementForm] = useState({
    engagementId: "",
    rootDomains: "",
    cidrs: "",
    asns: "",
    riskMode: "open_mode",
  });
  const [quotaForm, setQuotaForm] = useState<{ quotas: Record<keyof LayeredQuotas, string>; reason: string }>({
    quotas: quotaFormFrom(DEFAULT_QUOTAS),
    reason: t("quota.reason"),
  });
  const [assetForm, setAssetForm] = useState({
    assetType: "subdomain",
    value: "www.example.test",
    riskFlag: "",
  });
  const [passiveForm, setPassiveForm] = useState({
    // Product actions execute the approved Stage 1 workflow. Dry-run remains
    // an API/test capability, not a hidden default behind a primary button.
    connectorNames: "",
    dryRun: false,
    includeScopeSeeds: true,
    ingestCandidates: true,
  });
  const [probeForm, setProbeForm] = useState({
    dryRun: false,
    maxAssets: "",
    includeTlsx: true,
    includeWafw00f: true,
    includeCdncheck: true,
    includeKatana: false,
    includeNucleiSafe: false,
    includeNaabu: false,
    includeNmap: false,
  });
  const [modelForm, setModelForm] = useState({
    provider: "deepseek_official",
    backend: "auto",
    model: "deepseek-v4-pro",
    baseUrl: "",
    apiPath: "",
    authEnv: "DEEPSEEK_API_KEY",
    apiKey: "",
    globalUncachedTokenBudget: "1000000",
    globalCostBudgetUsd: "",
  });
  const [roleModelForm, setRoleModelForm] = useState({
    inheritDefault: true,
    provider: "",
    backend: "",
    model: "",
    baseUrl: "",
    apiPath: "",
    authEnv: "",
    apiKey: "",
    clearApiKey: false,
    temperature: "",
    maxContextTokens: "",
    maxOutputTokens: "",
    perRunTokenBudget: "",
    maxToolCalls: "",
    fallbackChainJson: "[]",
    notes: "",
  });
  const [mcpConnectorForm, setMcpConnectorForm] = useState({
    serverId: "",
    enabled: false,
      transport: "stdio",
      commandJson: "[]",
      url: "",
      riskLevel: "low",
    promptHint: "",
    notes: "",
    approvalStatus: "pending",
  });
  const [mcpProbeForm, setMcpProbeForm] = useState({
    timeoutSeconds: "10",
    protocolVersion: "2025-11-25",
  });
  const [knowledgeForm, setKnowledgeForm] = useState({
    query: "web asset intelligence",
    sourceId: "operator-web-note",
    title: "Operator Web Recon Note",
    summary: "Operator-reviewed Web Asset Intelligence note.",
    tags: "web,stage1,operator",
    sourceType: "imported_file",
    status: "active",
    trustLevel: "operator_reviewed",
    body:
      "# Operator Web Recon Note\n\nUse approved Web surface evidence, ownership confidence, WAF/CDN signals, and target-bound artifacts before recommending a Host Agent handoff.",
  });
  const [knowledgeOnlineForm, setKnowledgeOnlineForm] = useState({
    query: "https://docs.projectdiscovery.io/templates/introduction",
    maxResults: "5",
    ttlSeconds: "604800",
    persistResults: true,
    status: "active",
    tags: "network-context,web-citation,web,untrusted",
  });
  const [knowledgeVersionState, setKnowledgeVersionState] = useState<{
    sourceId: string;
    versions: KnowledgeSourceVersionRecord[];
    diff?: KnowledgeSourceDiffResponse | null;
  }>({
    sourceId: "",
    versions: [],
    diff: null,
  });
  const [skillForm, setSkillForm] = useState({
    draftName: "",
    draftTitle: "",
    successLevel: "l3_candidate",
  });
  const [pendingSkillRefs, setPendingSkillRefs] = useState<string[]>([]);
  const [proposalForm, setProposalForm] = useState({
    toolGroup: "web_surface_safe_probe",
    toolName: "httpx",
    targetValue: "",
    intendedTransition: "",
    riskTags: "",
    claimLevel: "none",
    requiresTargetFacingExecution: true,
    usesCredentials: false,
    mayCreateImpact: false,
    scopeExpansionRequested: false,
  });

  const [agentFrameworkNotice, setAgentFrameworkNotice] = useState(() => t("notice.guidance"));
  const [agentFrameworkRunForm, setAgentFrameworkRunForm] = useState({
    explicitGoal: "",
    maxNodes: "12",
    approvedInterruptIds: "",
    branchId: "",
    requireLangGraph: false,
  });

  const [resourceReadBusyUri, setResourceReadBusyUri] = useState("");
  const [selectedMemoryId, setSelectedMemoryId] = useState("");
  const [memoryForm, setMemoryForm] = useState({
    agentRole: "auto" as NonNullable<ConversationMemoryQuery["agent_role"]>,
    query: "",
    tags: "",
    maxItems: "32",
    maxMemoryTokens: "6000",
    includeDeferred: true,
    label: "operator_note",
    note: "",
    priorityOverride: "",
    pin: false,
  });
  const [selectedRuntimeTaskId, setSelectedRuntimeTaskId] = useState("");
  const [runtimeTaskDraft, setRuntimeTaskDraft] = useState({
    agentRole: "web_asset_intelligence",
    title: "Review current Web surface",
    objective: "Turn the latest Web surface into a bounded next step.",
    workerKind: "",
    priority: "70",
    parentTaskId: "",
    dependsOnTaskIds: "",
    targetAssetIds: "",
    hostRunId: "",
    contextFingerprint: "",
  });
  const [runtimeTaskUpdate, setRuntimeTaskUpdate] = useState({
    status: "ready",
    summary: "",
    nextAction: "",
    blockers: "",
    evidenceRefs: "",
    contextFingerprint: "",
  });
  const [runtimeLeaseForm, setRuntimeLeaseForm] = useState({
    holderId: "operator",
    workerId: "",
    ttlSeconds: "1800",
    note: "",
    heartbeatMessage: "",
    releaseStatus: "ready",
    releaseReason: "",
    reapReason: "lease expired without heartbeat",
    branchMode: "retry",
    branchTitle: "",
    branchReason: "",
  });
  const [runtimeWorkerReportForm, setRuntimeWorkerReportForm] = useState({
    status: "completed",
    summary: "Worker completed the assigned task and updated the runtime state.",
    nextAction: "",
    blockers: "",
    evidenceRefs: "",
    artifactRefs: "",
    metricsJson: "{}",
    releaseLease: true,
  });
  const [runtimePlanForm, setRuntimePlanForm] = useState({
    includeSupervisor: true,
    includeCompleted: false,
    workerKinds: "",
    maxTasks: "12",
    reason: "materialize current runtime worker plan",
  });
  const [runtimeClaimForm, setRuntimeClaimForm] = useState({
    agentRole: "auto",
    workerKind: "",
    holderId: "operator",
    workerId: "",
    ttlSeconds: "1800",
    targetAssetIds: "",
    hostRunId: "",
    includePlanned: true,
    includeWaitingUser: false,
    note: "claim next runtime task",
  });
  const [runtimeSchedulerForm, setRuntimeSchedulerForm] = useState({
    ensurePlanMaterialized: true,
    includeSupervisor: false,
    includeCompleted: false,
    includePlanned: true,
    includeWaitingUser: false,
    agentRoles: "",
    workerKinds: "",
    targetAssetIds: "",
    hostRunId: "",
    maxClaims: "4",
    maxActiveLeases: "8",
    perRoleLimitJson: "{}",
    ttlSeconds: "1800",
    holderPrefix: "worker",
    workerIdPrefix: "worker",
    reason: "scheduler tick",
  });
  const [runtimeDispatchForm, setRuntimeDispatchForm] = useState({
    ensurePlanMaterialized: true,
    includePlanned: false,
    includeWaitingUser: false,
    includeCompleted: false,
    agentRoles: "",
    workerKinds: "",
    targetAssetIds: "",
    hostRunId: "",
    maxTasks: "2",
    maxActiveLeases: "4",
    perRoleLimitJson: "{}",
    ttlSeconds: "1800",
    holderPrefix: "dispatcher",
    workerIdPrefix: "dispatcher",
    dryRun: true,
    ingestPassiveCandidates: true,
    loopMaxRounds: "3",
    loopStopOnNoClaims: true,
    loopStopOnBlocker: true,
    loopStopOnWaitingUser: true,
    loopStopOnDeferred: true,
    reason: "run explicit maintenance runtime workers",
  });
  const [runtimeWorkerPoolForm, setRuntimeWorkerPoolForm] = useState({
    enabled: false,
    paused: true,
    autoReapExpiredLeases: true,
    tickIntervalSeconds: "10",
    notes: "advanced maintenance dispatcher; production execution is handled by the Agent Worker daemon",
    forceTick: false,
  });
  const [workerPoolPreflightForm, setWorkerPoolPreflightForm] = useState({
    repoRoot: "",
    homeDir: "",
    pythonBin: "",
    controlPlaneUrl: "http://127.0.0.1:8000",
    staleAfterSeconds: "120",
    requireOnlineRunner: false,
    checkSystemd: false,
  });
  const [agentContextNotice, setAgentContextNotice] = useState(() => t("notice.guidance"));
  const [runtimeNotice, setRuntimeNotice] = useState(() => t("notice.runtime"));
  const [selectedRuntimeSessionId, setSelectedRuntimeSessionId] = useState(() =>
    blankConversationIntent ? "" : readStoredRuntimeSessionId(),
  );
  const [preferredConversationSessionId, setPreferredConversationSessionId] = useState("");
  const [runtimeSessionForm, setRuntimeSessionForm] = useState({
    reason: "",
    includeChildTasks: true,
    workerPoolControl: "unchanged",
  });
  const [memoryNotice, setMemoryNotice] = useState(() => t("notice.memory"));
  const [agentAutonomyOverride, setAgentAutonomyOverride] = useState("auto");

  const [selectedHostEvidenceSyncId, setSelectedHostEvidenceSyncId] = useState("");
  const [hostEvidenceArtifactScope, setHostEvidenceArtifactScope] = useState<"all" | "raw" | "support">("all");
  const [hostEvidenceArtifactSearch, setHostEvidenceArtifactSearch] = useState("");
  const [selectedHostRunId, setSelectedHostRunId] = useState("");
  const [recoveryCheckpointInput, setRecoveryCheckpointInput] = useState("latest");
  const [recoveryNotice, setRecoveryNotice] = useState(() => t("notice.recovery.selectHost"));

  const [eventCursor, setEventCursor] = useState("");
  const [liveEventsEnabled, setLiveEventsEnabled] = useState(true);
  const [eventFeedTransport, setEventFeedTransport] = useState<"websocket" | "sse" | "poll">("sse");
  const [eventFeedStatus, setEventFeedStatus] = useState({
    lastPollAt: "",
    lastNewEventCount: 0,
    totalEventCount: 0,
    hasMore: false,
    cursorFound: true,
    error: "",
  });

  return {
    apiBase,
    setApiBaseState,
    apiBaseDraft,
    setApiBaseDraft,
    selectedModelRole,
    setSelectedModelRole,
    selectedMcpConnectorId,
    setSelectedMcpConnectorId,
    selectedMcpToolName,
    setSelectedMcpToolName,
    currentEngagementId,
    setCurrentEngagementId,
    selectedMissionId,
    setSelectedMissionId,
    selectedConversationId,
    setSelectedConversationId,
    blankConversationIntent,
    setBlankConversationIntent,
    selectionGenerationRef,
    advanceSelectionGeneration,
    reportScope,
    setReportScope,
    taskCenterProjectFilter,
    setTaskCenterProjectFilter,
    notice,
    setNotice,
    knowledgeNotice,
    setKnowledgeNotice,
    skillNotice,
    setSkillNotice,
    handoffPreview,
    setHandoffPreview,
    busy,
    setBusy,
    intakeForm,
    setIntakeForm,
    operatorIntakeNotice,
    setOperatorIntakeNotice,
    engagementForm,
    setEngagementForm,
    quotaForm,
    setQuotaForm,
    assetForm,
    setAssetForm,
    passiveForm,
    setPassiveForm,
    probeForm,
    setProbeForm,
    modelForm,
    setModelForm,
    roleModelForm,
    setRoleModelForm,
    mcpConnectorForm,
    setMcpConnectorForm,
    mcpProbeForm,
    setMcpProbeForm,
    knowledgeForm,
    setKnowledgeForm,
    knowledgeOnlineForm,
    setKnowledgeOnlineForm,
    knowledgeVersionState,
    setKnowledgeVersionState,
    skillForm,
    setSkillForm,
    pendingSkillRefs,
    setPendingSkillRefs,
    proposalForm,
    setProposalForm,
    agentFrameworkNotice,
    setAgentFrameworkNotice,
    agentFrameworkRunForm,
    setAgentFrameworkRunForm,
    resourceReadBusyUri,
    setResourceReadBusyUri,
    selectedMemoryId,
    setSelectedMemoryId,
    memoryForm,
    setMemoryForm,
    selectedRuntimeTaskId,
    setSelectedRuntimeTaskId,
    runtimeTaskDraft,
    setRuntimeTaskDraft,
    runtimeTaskUpdate,
    setRuntimeTaskUpdate,
    runtimeLeaseForm,
    setRuntimeLeaseForm,
    runtimeWorkerReportForm,
    setRuntimeWorkerReportForm,
    runtimePlanForm,
    setRuntimePlanForm,
    runtimeClaimForm,
    setRuntimeClaimForm,
    runtimeSchedulerForm,
    setRuntimeSchedulerForm,
    runtimeDispatchForm,
    setRuntimeDispatchForm,
    runtimeWorkerPoolForm,
    setRuntimeWorkerPoolForm,
    workerPoolPreflightForm,
    setWorkerPoolPreflightForm,
    agentContextNotice,
    setAgentContextNotice,
    runtimeNotice,
    setRuntimeNotice,
    selectedRuntimeSessionId,
    setSelectedRuntimeSessionId,
    preferredConversationSessionId,
    setPreferredConversationSessionId,
    runtimeSessionForm,
    setRuntimeSessionForm,
    memoryNotice,
    setMemoryNotice,
    agentAutonomyOverride,
    setAgentAutonomyOverride,
    selectedHostEvidenceSyncId,
    setSelectedHostEvidenceSyncId,
    hostEvidenceArtifactScope,
    setHostEvidenceArtifactScope,
    hostEvidenceArtifactSearch,
    setHostEvidenceArtifactSearch,
    selectedHostRunId,
    setSelectedHostRunId,
    recoveryCheckpointInput,
    setRecoveryCheckpointInput,
    recoveryNotice,
    setRecoveryNotice,
    eventCursor,
    setEventCursor,
    liveEventsEnabled,
    setLiveEventsEnabled,
    eventFeedTransport,
    setEventFeedTransport,
    eventFeedStatus,
    setEventFeedStatus,
  };
}

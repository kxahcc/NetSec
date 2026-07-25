import { useState } from "react";

import { getApiBase } from "../api";
import type { Locale } from "../i18n";
import {
  DEFAULT_QUOTAS,
  quotaFormFrom,
  readStoredConversationId,
  readStoredEngagementId,
} from "../app-support";
import type {
  ConversationMemoryQuery,
  KnowledgeSourceDiffResponse,
  KnowledgeSourceVersionRecord,
  LayeredQuotas,
  ModelAgentRole,
} from "../types";

export function useConsoleLocalState({
  locale,
  t,
}: {
  locale: Locale;
  t: (key: string) => string;
}) {
  const [apiBase, setApiBaseState] = useState(() => getApiBase());
  const [apiBaseDraft, setApiBaseDraft] = useState(() => getApiBase());
  const [selectedModelRole, setSelectedModelRole] = useState<ModelAgentRole>("host_pentest");
  const [selectedMcpConnectorId, setSelectedMcpConnectorId] = useState("");
  const [selectedMcpToolName, setSelectedMcpToolName] = useState("");
  const [currentEngagementId, setCurrentEngagementId] = useState(readStoredEngagementId);
  const [selectedMissionId, setSelectedMissionId] = useState("");
  const [selectedConversationId, setSelectedConversationId] = useState(readStoredConversationId);
  const [reportScope, setReportScope] = useState<"mission" | "engagement">("mission");
  const [notice, setNotice] = useState(() => t("notice.ready"));
  const [knowledgeNotice, setKnowledgeNotice] = useState(() => t("notice.knowledge"));
  const [skillNotice, setSkillNotice] = useState(() => t("notice.skill"));
  const [handoffPreview, setHandoffPreview] = useState<string>(() => t("notice.handoff"));
  const [busy, setBusy] = useState(false);

  const [intakeForm, setIntakeForm] = useState({
    message: "",
    engagementId: "",
    preferredStartPhase: "auto",
    riskMode: "manual_review",
    autonomyMode: "auto",
    skillMode: "auto",
    knowledgeEnabled: true,
    useContextCache: true,
    seedCandidateAssets: true,
  });
  const [operatorIntakeNotice, setOperatorIntakeNotice] = useState(() => t("notice.intake"));

  const [engagementForm, setEngagementForm] = useState({
    engagementId: readStoredEngagementId() || "local-authorized-test",
    rootDomains: "example.test",
    cidrs: "",
    asns: "",
    riskMode: "manual_review",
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
    connectorNames: "scope_seed",
    dryRun: true,
    includeScopeSeeds: true,
    ingestCandidates: true,
  });
  const [probeForm, setProbeForm] = useState({
    dryRun: true,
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
    model: "deepseek-chat",
    baseUrl: "",
    apiPath: "",
    authEnv: "DEEPSEEK_API_KEY",
    apiKey: "",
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
    serverId: "external-reference",
    enabled: false,
    transport: "stdio",
    commandJson: "[\"npx\", \"-y\", \"@modelcontextprotocol/server-filesystem\", \"/tmp/netsec-mcp-readonly\"]",
    url: "http://127.0.0.1:9900/mcp",
    allowedAgentRoles: "supervisor",
    phases: "report",
    riskLevel: "low",
    promptHint: "Use only after operator review of external MCP tool schemas.",
    notes: "External MCP connector metadata; local Kali tools stay native NetSec adapters.",
    exposeToLlm: false,
    requireSchemaReview: true,
    schemaReviewStatus: "not_started",
    approvedToolNames: "",
  });
  const [mcpToolSchemaForm, setMcpToolSchemaForm] = useState({
    toolName: "external.lookup",
    title: "External lookup",
    description: "Operator-reviewed external MCP tool schema.",
    inputSchemaJson:
      "{\n  \"type\": \"object\",\n  \"properties\": {\n    \"query\": {\"type\": \"string\"}\n  },\n  \"required\": [\"query\"]\n}",
    outputSchemaJson: "{}",
    allowedAgentRoles: "supervisor",
    phases: "report",
    riskLevel: "low",
    reviewStatus: "pending",
    exposeToLlm: false,
    requiresHumanGate: false,
    requiresPolicyDecision: false,
    notes: "Imported schema is inert until reviewed and exposed.",
  });
  const [mcpProbeForm, setMcpProbeForm] = useState({
    timeoutSeconds: "10",
    protocolVersion: "2025-11-25",
    discoverTools: true,
    importDiscoveredSchemas: false,
  });
  const [mcpToolCallForm, setMcpToolCallForm] = useState({
    agentRole: "supervisor",
    currentPhase: "report",
    argumentsJson: "{\n  \"query\": \"example\"\n}",
    dryRun: true,
    confirmed: false,
    timeoutSeconds: "30",
    reason: "Operator-reviewed external MCP tool call.",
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
  const [skillLifecycleForm, setSkillLifecycleForm] = useState({
    selectedSkill: "",
    status: "deprecated",
    importMarkdown:
      "---\nschema_version: v2.skill/1\nname: imported-web-review\nversion: 0.1.0\nstatus: draft\nsummary: Imported reviewed Skill draft.\nreview:\n  sanitized: true\n---\n# Imported Web Review\n\nUse only target-bound evidence and approved scope.\n",
    evalTechnologies: "web",
    evalServices: "http,https",
    evalFamilies: "exposure,weak-configuration",
    evalEvidenceRefs: "manual-evidence-ref",
  });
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

  const [agentFrameworkNotice, setAgentFrameworkNotice] = useState(
    "Agent framework state is derived from engagement events, approvals, evidence, Knowledge and Skills.",
  );
  const [agentFrameworkRunForm, setAgentFrameworkRunForm] = useState({
    explicitGoal: "",
    maxNodes: "12",
    approvedInterruptIds: "",
    branchId: "",
    requireLangGraph: false,
    runSafeWorkerLoop: false,
    safeWorkerLoopDryRun: true,
    safeWorkerLoopIncludePlanned: false,
    safeWorkerLoopRounds: "3",
    safeWorkerLoopMaxTasks: "4",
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
    reason: "dispatch safe runtime workers",
  });
  const [runtimeWorkerPoolForm, setRuntimeWorkerPoolForm] = useState({
    enabled: false,
    paused: true,
    autoReapExpiredLeases: true,
    tickIntervalSeconds: "10",
    notes: "operator-controlled background execution; background daemon can attach later",
    forceTick: false,
  });
  const [workerPoolPreflightForm, setWorkerPoolPreflightForm] = useState({
    repoRoot: "",
    homeDir: "",
    pythonBin: "",
    controlPlaneUrl: "http://127.0.0.1:8765",
    staleAfterSeconds: "120",
    requireOnlineRunner: false,
    checkSystemd: false,
  });
  const [agentContextNotice, setAgentContextNotice] = useState(() => t("notice.guidance"));
  const [runtimeNotice, setRuntimeNotice] = useState(() =>
    locale === "zh-CN"
      ? "创建或选择一个任务后，可以在这里查看后台执行与会话恢复状态。"
      : "Create or select a task to inspect background execution and session recovery.",
  );
  const [selectedRuntimeSessionId, setSelectedRuntimeSessionId] = useState("");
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
  const [recoveryNotice, setRecoveryNotice] = useState("Select a Host run to inspect recovery state.");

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
    reportScope,
    setReportScope,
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
    mcpToolSchemaForm,
    setMcpToolSchemaForm,
    mcpProbeForm,
    setMcpProbeForm,
    mcpToolCallForm,
    setMcpToolCallForm,
    knowledgeForm,
    setKnowledgeForm,
    knowledgeOnlineForm,
    setKnowledgeOnlineForm,
    knowledgeVersionState,
    setKnowledgeVersionState,
    skillForm,
    setSkillForm,
    skillLifecycleForm,
    setSkillLifecycleForm,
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

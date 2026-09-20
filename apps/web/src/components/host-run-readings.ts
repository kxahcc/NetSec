import { nextActionLabel } from "./agent-conversation-labels";

export function hostNextActionTitle(
  state: {
    selectedHostRun: any;
    hostStageState: any;
    hostModelReady: boolean;
    hasPendingGate: boolean;
    proofLoopTasks: any[];
  },
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (!state.selectedHostRun) return L("generated.selectOrCreateAHostRun");
  if (!state.hostModelReady) return L("generated.configureTheHostAgentModel");
  if (!state.hostStageState) return L("generated.loadHostStageState");
  if (state.selectedHostRun.status === "prepared") return L("generated.waitingForAgentRuntimeResume");
  if (state.hasPendingGate) return L("generated.handleOperatorApproval");
  if (!state.proofLoopTasks.length) return L("generated.materializeProofLoopTasks");
  const status = String(state.hostStageState.state?.status || "").toLowerCase();
  if (status === "completed" || status === "succeeded") return L("generated.reviewEvidenceAndReport");
  if (["blocked", "deferred", "interrupted"].includes(status)) return L("generated.reviewBlockerAndRepair");
  return L("generated.runTheHostAgent");
}

export function hostNextActionHint(
  state: {
    selectedHostRun: any;
    hostStageState: any;
    hostModelReady: boolean;
    hasPendingGate: boolean;
    currentNextAction: string;
    proofLoopTasks: any[];
  },
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (!state.selectedHostRun) {
    return L("generated.createAHostRunFromStage1AssetsOrSelectAPrepared");
  }
  if (!state.hostModelReady) {
    return L("generated.youCanInspectHandoffEvidenceWithoutAModelButRealAgentExecution");
  }
  if (!state.hostStageState) {
    return L("generated.reloadTheStageToLoadLanggraphProofLoopCheckpointsEvidenceAndPending");
  }
  if (state.selectedHostRun.status === "prepared") {
    return L("generated.theHostMissionIsPreparedFromItsCheckpointAgentRuntimeWillContinue");
  }
  if (state.hasPendingGate) {
    return L("generated.reviewTheRequestedActionTargetAndRiskBeforeApprovalRejectOrFork");
  }
  if (!state.proofLoopTasks.length) {
    return L("generated.convertTheHostHandoffIntoRecoverableAndObservableProofLoopNodeTasks");
  }
  return compact(
    state.currentNextAction ||
      L("generated.letTheSupervisorContinueFromStateEvidenceKnowledgeSkillsAndToolObservations"),
    210,
  );
}

export function hostFailureSummary(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const raw = String(value || "").trim();
  const normalized = raw.toLowerCase();
  if (normalized.includes("all llm provider routes failed") || normalized.includes("provider routes failed")) {
    return L("generated.allModelRoutesWereUnavailableCheckTheApiKeyModelNameNetwork");
  }
  if (normalized.includes("dependency") || normalized.includes("not found")) {
    return L("generated.theHostRunIsMissingADependencyOrToolCompleteTheKali");
  }
  if (normalized.includes("timeout") || normalized.includes("unreachable")) {
    return L("generated.theHostRunCouldNotReachARequiredServiceCheckTheTarget");
  }
  return raw || L("generated.theProcessExitedUnexpectedlyReviewTheTechnicalDetailAndRecoveryGuidance");
}

export function hostStatusLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "unknown").toLowerCase();
  const labels: Record<string, string> = {
    unknown: "generated.unknown",
    planned: "generated.notExecuted",
    ready: "generated.notExecuted",
    running: "generated.running.145ef09c",
    // The graph has released this node to the Agent Worker. It is active work,
    // not an operator gate or a degraded runtime state.
    waiting_worker: "generated.running.145ef09c",
    waiting_user: "generated.waitingUser",
    blocked: "generated.blocked.7beb71d1",
    deferred: "generated.deferred",
    completed: "generated.completed.522d802f",
    succeeded: "generated.succeeded.66a8d090",
    failed: "generated.failed.a15f8ba3",
    // "cancelled" here means the runtime board retired the node when the run
    // reached its terminal Host state -- on a web-led run the L1-L3 service
    // lane is materialised but never part of the route, and labelling that
    // "cancelled" reads as "we started it and aborted" (operator report).
    cancelled: "generated.stageNotUsedByRoute",
    interrupted: "generated.interrupted.f2acde95",
    not_loaded: "generated.notLoaded",
    prepared: "generated.prepared",
    materialized: "generated.materialized",
    untracked: "generated.untracked",
  };
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

export function reasoningPatternLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    context_assembly: "generated.contextAssembly",
    react: "generated.react",
    plan_execute: "generated.planExecute",
    plan_and_execute: "generated.planAndExecute",
    rag_augmented_planning: "generated.ragAugmentedPlanning",
    reflection: "generated.reflection.78a7b36d",
    evidence_judge: "generated.evidenceJudge.861771d3",
    tool_loop: "generated.toolLoop",
    knowledge_grounding: "generated.knowledgeGrounding",
    skill_guided: "generated.skillGuided",
    safe_validation: "generated.safeValidation.ef871c19",
    strategy_comparison: "generated.strategyComparison",
    human_in_the_loop: "generated.humanInTheLoop",
    checkpoint_before_action: "generated.checkpointBeforeAction",
    proof_loop: "generated.proofLoop.ddc448c8",
    feedback_control_validation: "generated.feedbackControlValidation",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}

export function stageLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    web_asset: "generated.stage1Asset",
    host_pentest: "generated.stage2Host",
    report: "generated.report.f5cb81dc",
    host_report_recovery: "generated.hostReportRecovery",
    knowledge: "generated.knowledge.09bc0958",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}

export function budgetStatusLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "untracked").toLowerCase();
  const labels: Record<string, string> = {
    ok: "generated.ok",
    ready: "generated.ready.34d6b6c3",
    warning: "generated.warning.55f123ba",
    exhausted: "generated.exhausted",
    blocked: "generated.blocked.7beb71d1",
    untracked: "generated.untracked",
  };
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

export function controlActionLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    "": "generated.noControlAction",
    pause: "generated.pause.631114ef",
    paused: "generated.paused.55c26b97",
    continue: "generated.continue.bfcdb1fc",
    resumed: "generated.resumed.613e020a",
    cancel: "generated.cancel",
    cancelled: "generated.cancelled.ae345620",
    fork: "generated.fork",
    checkpoint: "generated.checkpoint.9528cb7f",
    approve: "generated.approve.b96f0dc7",
    approved: "generated.approved",
    reject: "generated.reject",
    rejected: "generated.rejected",
  };
  const label = labels[normalized];
  return label ? L(label) : value || L("generated.noControlAction");
}

export function hostGateLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    host_high_risk_action: "generated.highRiskActionApproval",
    host_high_risk_gate: "generated.highRiskActionApproval",
    host_checkpoint_resume: "generated.resumeFromCheckpoint.ca8bb7a3",
    l4_control_validation: "generated.l4ControlValidation.42335f93",
    l5_impact_validation: "generated.l5ImpactValidation.da143e8b",
  };
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ") || "-";
}

export function routeSourceLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    runtime: "generated.runtime.32a288ef",
    role_profile: "generated.roleProfile",
    default_provider: "generated.defaultProvider",
    fallback: "generated.fallback",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}

/**
 * Every phase a Host run's checkpoint can be stamped with, in the reader's words.
 *
 * A checkpoint records the graph node it was taken at, so this table has to cover the node
 * ids the platform's graphs declare -- and a run on the obligation graph was stamped with
 * ids this table did not know (`decide`), which is how a Chinese panel came to read
 * "decide · 步骤 8".  `scripts/check-run-vocabulary.mjs` compares the table against the
 * graph's own node list so a node id cannot reach the operator unnamed.
 */
const HOST_PHASE_LABELS: Record<string, string> = {
    idle: "generated.idle.0431e020",
    host_context_bootstrap: "generated.hostContextBootstrap",
    l1_service_recheck: "generated.l1ServiceRecheck",
    l2_hypothesis_generation: "generated.l2HypothesisGeneration",
    l3_safe_validation: "generated.l3SafeValidation",
    poc_strategy_selection: "generated.pocStrategySelection",
    host_high_risk_gate: "generated.highRiskGate",
    command_primitive_verification: "generated.commandPrimitiveVerification",
    l4_control_validation: "generated.l4ControlValidation",
    l5_impact_validation: "generated.l5ImpactValidation",
    host_evidence_judge: "generated.evidenceJudge.861771d3",
    host_repair_reflection: "generated.reflection.78a7b36d",
    host_checkpoint_resume: "generated.resumeFromCheckpoint.ca8bb7a3",
    host_report_recovery: "generated.hostReportRecovery",
    prepare_context: "generated.prepareHostContext",
    service_review: "generated.serviceReview",
    hypothesis: "generated.hypothesis",
    safe_validation: "generated.safeValidation.ef871c19",
    poc_strategy: "generated.pocStrategy.1068ffac",
    high_risk_gate: "generated.highRiskGate.ab2d39ee",
    command_primitive: "generated.commandPrimitive",
    l4_l5: "generated.l4L5Proof",
    report: "generated.report.f5cb81dc",
    node: "generated.stageNode",
    web_attack_channel_review: "generated.webAttackChannelReview",
    web_existence_validation: "generated.webExistenceValidation",
    web_access_validation: "generated.webAccessValidation",
    // The obligation graph's five roles (see the agent framework's graph spec): a run on it
    // records these as its checkpoint phases.
    enumerate: "hostPhase.enumerate",
    decide: "hostPhase.decide",
    prove: "hostPhase.prove",
    verify: "hostPhase.verify",
    close: "hostPhase.close",
};

export function hostPhaseLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const label = HOST_PHASE_LABELS[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ") || "-";
}

function parseStepIndex(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

export function hostStepLabel(
  stepIndex: unknown,
  phase: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const parsed = parseStepIndex(stepIndex);
  if (parsed !== null && parsed >= 0) {
    return `${L("generated.step")} ${parsed}`;
  }
  const phaseLabel = hostPhaseLabel(phase, L);
  return phaseLabel !== "-" ? `${phaseLabel} · ${L("generated.stepIndexUnavailable")}` : L("generated.stepIndexUnavailable");
}

export function hostLatestProgressLabel(
  stepIndex: unknown,
  phase: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const parsed = parseStepIndex(stepIndex);
  if (parsed !== null && parsed > 0) return hostStepLabel(parsed, phase, L);
  const phaseLabel = hostPhaseLabel(phase || "idle", L);
  return `${phaseLabel} · ${L("generated.notStarted")}`;
}

export function checkpointDisplayLabel(
  index: number,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  return L("generated.checkpointNumber", { value1: index });
}

export function hostNextActionSummary(value: string | null | undefined, nodeId: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const text = String(value || "");
  const normalized = text.toLowerCase();
  const normalizedNodeId = String(nodeId || "").toLowerCase();
  const nodeMessageKeys: Record<string, string> = {
    host_context_bootstrap: "host.nextAction.host_context_bootstrap",
    l1_service_recheck: "host.nextAction.l1_service_recheck",
    l2_hypothesis_generation: "host.nextAction.l2_hypothesis_generation",
    l3_safe_validation: "host.nextAction.l3_safe_validation",
    poc_strategy_selection: "host.nextAction.poc_strategy_selection",
    host_high_risk_gate: "host.nextAction.host_high_risk_gate",
    command_primitive_verification: "host.nextAction.command_primitive_verification",
    l4_control_validation: "host.nextAction.l4_control_validation",
    l5_impact_validation: "host.nextAction.l5_impact_validation",
    host_evidence_judge: "host.nextAction.host_evidence_judge",
    host_repair_reflection: "host.nextAction.host_repair_reflection",
    host_checkpoint_resume: "host.nextAction.host_checkpoint_resume",
    host_report_recovery: "host.nextAction.host_report_recovery",
    web_attack_channel_review: "host.nextAction.web_attack_channel_review",
    web_existence_validation: "host.nextAction.web_existence_validation",
    web_access_validation: "host.nextAction.web_access_validation",
  };
  if (nodeMessageKeys[normalizedNodeId]) {
    return L(nodeMessageKeys[normalizedNodeId]);
  }
  if (normalized.includes("continue host stage node")) {
    return L("generated.continueWithKnowledgeSkillsAndTargetBoundEvidence", { value1: hostPhaseLabel(nodeId, L) });
  }
  if (normalized.includes("start or resume the host runtime")) {
    return L("generated.confirmStartingOrResumingTheHostRuntimeFirst");
  }
  if (normalized.includes("keep this node planned until prerequisite")) {
    return L("generated.keepPlannedUntilPrerequisiteFactsAndEvidenceAreAvailable");
  }
  if (normalized.includes("ask the operator to approve")) {
    return L("generated.askTheOperatorToReviewTheActionTargetAndRiskBeforeContinuing");
  }
  if (
    normalized.includes("continue evidence-driven proof loop") ||
    normalized.includes("continue host proof-loop") ||
    normalized.includes("continue the host proof-loop")
  ) {
    return L("generated.continueWithKnowledgeSkillsAndTargetBoundEvidence", { value1: hostPhaseLabel(nodeId, L) });
  }
  if (normalized.includes("run evidence judge") || normalized.includes("ask evidence judge")) {
    return L("generated.reviewEvidenceAndReport");
  }
  if (normalized.includes("stop active testing") || normalized.includes("generate report")) {
    return L("generated.reviewEvidenceAndReport");
  }
  // Stage-1 hands the run to target selection with a model-authored sentence.
  // Without a rule it fell through to the raw text, so the right-hand panel read
  // English next to an otherwise Chinese page.
  if (normalized.includes("web security candidates") && normalized.includes("skills")) {
    return L("generated.reviewWebSecurityCandidatesAndSelectSkills");
  }
  // Anything else the platform or the model wrote goes through the shared
  // next-action table before falling back to the raw sentence, so the Host
  // surfaces cannot print English platform text that another surface already
  // knows how to localize.
  return compact(nextActionLabel(text, L), 150);
}

export function artifactKindLabel(
  value: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const normalized = String(value || "").toLowerCase().trim();
  const labels: Record<string, string> = {
    raw: "generated.raw",
    raw_output: "generated.raw",
    support: "generated.support",
    supporting: "generated.support",
    command: "generated.hostArtifactKindCommand",
    transcript: "generated.transcriptTail",
    json: "generated.hostArtifactKindStructured",
    structured: "generated.hostArtifactKindStructured",
  };
  return labels[normalized] ? L(labels[normalized]) : normalized.replace(/[_-]/g, " ") || L("generated.unknown");
}

export function evidenceTypeLabel(
  value: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const normalized = String(value || "").toLowerCase().trim();
  const labels: Record<string, string> = {
    service_observation: "generated.hostEvidenceTypeServiceObservation",
    command_result: "generated.hostEvidenceTypeCommandResult",
    command_execution: "generated.hostEvidenceTypeCommandResult",
    proof: "generated.hostEvidenceTypeProof",
    screenshot: "generated.hostEvidenceTypeScreenshot",
    raw_output: "generated.raw",
    web_asset: "generated.stage1Asset",
    host_pentest: "generated.stage2Host",
  };
  return labels[normalized] ? L(labels[normalized]) : normalized.replace(/[_-]/g, " ") || L("generated.unknown");
}

export function streamLabel(
  value: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const normalized = String(value || "").toLowerCase().trim();
  const labels: Record<string, string> = {
    stdout: "generated.hostEvidenceStreamStdout",
    stderr: "generated.hostEvidenceStreamStderr",
    combined: "generated.hostEvidenceStreamCombined",
  };
  return labels[normalized] ? L(labels[normalized]) : normalized.replace(/[_-]/g, " ") || "-";
}
import { compact } from "../ui-format";

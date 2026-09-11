import { BranchesOutlined, MessageOutlined, PauseOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import type { WorkspaceId } from "../../product/workspaces";
import type { AgentRuntimeSnapshot, AgentRuntimeTask } from "../../types";
import { compact } from "../../ui-format";
import {
  nextActionLabel as conversationNextActionLabel,
  phaseLabel as conversationPhaseLabel,
} from "../../components/agent-conversation-utils";

type RuntimeSession = NonNullable<AgentRuntimeSnapshot["sessions"]>[number];
export type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;
export type WorkspaceTarget = WorkspaceId;

export function TaskCenterNextStepCard({
  L,
  tasks,
  sessions,
  selectedRuntimeTask,
  selectedRuntimeSession,
  selectedResultWorkspace,
  pendingActionCount,
  waitingCount,
  blockedCount,
  runningCount,
  onOpenCockpit,
  onOpenWorkspace,
  runAction,
  onContinueSession,
  onPauseSession,
  onForkSession,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  tasks: AgentRuntimeTask[];
  sessions: RuntimeSession[];
  selectedRuntimeTask: AgentRuntimeTask | null;
  selectedRuntimeSession: RuntimeSession | null;
  selectedResultWorkspace: WorkspaceTarget | null;
  pendingActionCount: number;
  waitingCount: number;
  blockedCount: number;
  runningCount: number;
  onOpenCockpit: () => void;
  onOpenWorkspace: (workspace: WorkspaceTarget) => void;
  runAction: RunAction;
  onContinueSession: () => Promise<unknown> | unknown;
  onPauseSession: () => Promise<unknown> | unknown;
  onForkSession: (taskId?: string) => Promise<unknown> | unknown;
}) {
  const hasAnyWork = tasks.length > 0 || sessions.length > 0;
  const selectedTitle =
    selectedRuntimeTask?.title ||
    selectedRuntimeTask?.objective ||
    (selectedRuntimeSession ? sessionTitle(selectedRuntimeSession, tasks, L) : "");

  if (!hasAnyWork) {
    return (
      <section className="panel span-12 task-next-step-card">
        <div>
          <p className="eyebrow">{L("generated.nextStep")}</p>
          <h3>{L("generated.createTheFirstTaskFromAgentChat")}</h3>
          <p className="muted">{L("generated.theTaskCenterShowsSessionsStagesPauseContinueForksAndPendingDecisions")}</p>
        </div>
        <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
          {L("generated.openAgentChat")}
        </Button>
      </section>
    );
  }

  if (pendingActionCount || waitingCount) {
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">{L("generated.nextStep")}</p>
          <h3>{L("generated.reviewOperatorDecisions")}</h3>
          <p className="muted">{L("generated.someTasksAreWaitingForYourDecisionOpenTheConversationToReview")}</p>
        </div>
        <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
          {L("generated.reviewDecisions")}
        </Button>
      </section>
    );
  }

  if (blockedCount) {
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">{L("generated.nextStep")}</p>
          <h3>{L("generated.reviewFailureAttributionAndRecovery")}</h3>
          <p className="muted">{L("generated.blockedTasksShouldBeReviewedThroughObservationsFailureCategoriesAndRecoverySuggestions")}</p>
        </div>
        <Space className="button-row" wrap>
          <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
            {L("generated.openConversation")}
          </Button>
          {selectedResultWorkspace ? (
            <Button onClick={() => onOpenWorkspace(selectedResultWorkspace)}>
              {L("generated.openStageResult")}
            </Button>
          ) : null}
        </Space>
      </section>
    );
  }

  return (
    <section className={`panel span-12 task-next-step-card ${runningCount ? "active" : ""}`}>
      <div>
        <p className="eyebrow">{L("generated.nextStep")}</p>
        <h3>{selectedTitle ? compact(selectedTitle, 88) : L("generated.selectATaskAndContinue")}</h3>
        <p className="muted">
          {selectedRuntimeSession
            ? L("generated.continueTheCurrentSessionPauseItOrForkANewBranchFrom")
            : L("generated.selectATaskOrSessionToReturnToTheFullConversationAnd")}
        </p>
      </div>
      <Space className="button-row" wrap>
        <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
          {L("generated.openConversation")}
        </Button>
        <Button icon={<PlayCircleOutlined />} disabled={!selectedRuntimeSession} onClick={() => runAction(onContinueSession, L("generated.continueSessionFailed"))}>
          {L("generated.continue.e52f972c")}
        </Button>
        <Button icon={<PauseOutlined />} disabled={!selectedRuntimeSession} onClick={() => runAction(onPauseSession, L("generated.pauseSessionFailed"))}>
          {L("generated.pause")}
        </Button>
        <Button icon={<BranchesOutlined />} disabled={!selectedRuntimeSession} onClick={() => runAction(() => onForkSession(selectedRuntimeTask?.task_id), L("generated.forkSessionFailed"))}>
          {L("generated.fork.abd6f710")}
        </Button>
      </Space>
    </section>
  );
}

export function buildUserFacingTasks(tasks: AgentRuntimeTask[], sessions: RuntimeSession[]): AgentRuntimeTask[] {
  if (!tasks.length) {
    return [];
  }
  const sessionRootIds = new Set(sessions.map((session) => session.root_task_id).filter(Boolean));
  const sessionRoots = tasks.filter(
    (task) =>
      sessionRootIds.has(task.task_id) &&
      ((!task.parent_task_id && (task.agent_role === "supervisor" || task.worker_kind === "supervisor")) ||
        Boolean(task.branch_id || task.source_task_id)),
  );
  const supervisorRoots = tasks.filter(
    (task) => !task.parent_task_id && (task.agent_role === "supervisor" || task.worker_kind === "supervisor"),
  );
  const primary = sessionRoots.length ? sessionRoots : supervisorRoots;
  if (primary.length) {
    const byId = new Map(primary.map((task) => [task.task_id, task]));
    return Array.from(byId.values()).sort((left, right) => new Date(right.updated_at).getTime() - new Date(left.updated_at).getTime());
  }
  return [...tasks]
    .sort((left, right) => new Date(right.updated_at).getTime() - new Date(left.updated_at).getTime())
    .slice(0, 1);
}

export function lineageRootTaskId(
  task: AgentRuntimeTask,
  tasks: AgentRuntimeTask[],
  sessions: RuntimeSession[],
): string {
  const byTaskId = new Map(tasks.map((item) => [item.task_id, item]));
  const bySessionId = new Map(sessions.map((session) => [session.session_id, session]));
  let current = task;
  const visited = new Set<string>();
  while (current && !visited.has(current.task_id)) {
    visited.add(current.task_id);
    const sourceTask = current.source_task_id ? byTaskId.get(current.source_task_id) : null;
    if (sourceTask) {
      current = sourceTask;
      continue;
    }
    const sourceSessionId = String(current.metadata?.source_session_id || "");
    const sourceSession = sourceSessionId ? bySessionId.get(sourceSessionId) : null;
    const sourceSessionTask = sourceSession ? byTaskId.get(sourceSession.root_task_id) : null;
    if (sourceSessionTask) {
      current = sourceSessionTask;
      continue;
    }
    const parent = current.parent_task_id ? byTaskId.get(current.parent_task_id) : null;
    if (parent) {
      current = parent;
      continue;
    }
    break;
  }
  return current?.task_id || task.task_id;
}

export function sessionsForTaskLineage(
  task: AgentRuntimeTask,
  tasks: AgentRuntimeTask[],
  sessions: RuntimeSession[],
): RuntimeSession[] {
  const rootId = lineageRootTaskId(task, tasks, sessions);
  const byTaskId = new Map(tasks.map((item) => [item.task_id, item]));
  return sessions
    .filter((session) => {
      const rootTask = byTaskId.get(session.root_task_id);
      return rootTask ? lineageRootTaskId(rootTask, tasks, sessions) === rootId : false;
    })
    .sort((left, right) => new Date(left.created_at).getTime() - new Date(right.created_at).getTime());
}

export function buildRuntimePhaseStats(tasks: AgentRuntimeTask[], L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string) {
  const stages: Array<{ id: string; label: string; detail: string; workspace: WorkspaceTarget; probes: string[] }> = [
    {
      id: "planning",
      label: L("generated.planning"),
      detail: L("generated.supervisorTaskGraph"),
      workspace: "cockpit",
      probes: ["supervisor", "planning", "intake"],
    },
    {
      id: "assets",
      label: L("generated.assetsWeb"),
      detail: L("generated.discoveryOwnershipSurface"),
      workspace: "assets",
      probes: ["asset", "recon", "dns", "surface", "waf", "safe_validation"],
    },
    {
      id: "host",
      label: L("generated.hostPentest"),
      detail: L("generated.handoffProofLoop"),
      workspace: "host",
      probes: ["host", "proof", "poc", "command_primitive"],
    },
    {
      id: "context",
      label: "Knowledge / Skills",
      detail: L("generated.retrieveLoadDistill"),
      workspace: "knowledge",
      probes: ["knowledge", "skill"],
    },
    {
      id: "report",
      label: L("generated.reports.a8a004fd"),
      detail: L("generated.evidenceAuditMarkdown"),
      workspace: "reports",
      probes: ["report", "evidence"],
    },
  ];
  return stages.map((stage) => {
    const matched = tasks.filter((task) => {
      const haystack = `${task.phase || ""} ${task.worker_kind || ""} ${task.agent_role || ""} ${task.next_action || ""}`.toLowerCase();
      return stage.probes.some((probe) => haystack.includes(probe));
    });
    const waiting = matched.filter((task) => task.status === "waiting_user" || task.blockers.length > 0).length;
    return {
      id: stage.id,
      label: stage.label,
      detail: waiting ? L("generated.needsAttention.d14da018", { value1: waiting }) : stage.detail,
      workspace: stage.workspace,
      count: matched.length,
    };
  });
}

export function agentRoleLabel(role: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = role.toLowerCase();
  const labels: Record<string, string> = {
    supervisor: "generated.supervisor",
    web_asset_intelligence: "generated.webAssetAgent",
    host_pentest: "generated.hostPentestAgent",
    evidence_judge: "generated.evidenceJudge.0c120744",
    knowledge: "generated.knowledgeAgent",
    skill_distiller: "generated.skillDistiller",
    skill_reviewer: "generated.skillReviewer",
  };
  const label = labels[normalized];
  return label ? L(label) : compact(role.replace(/_/g, " "), 48);
}

export function phaseLabel(value: string | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  return conversationPhaseLabel(value, L);
}

export function formatTime(value?: string | null): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return compact(value, 18);
  return date.toLocaleString();
}

export function sessionTitle(session: RuntimeSession, tasks: AgentRuntimeTask[], L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const task = tasks.find((item) => item.task_id === session.root_task_id);
  if (task?.title || task?.objective) {
    return compact(task.title || task.objective, 58);
  }
  return L("generated.session", { value1: agentRoleLabel(session.agent_role, L) });
}

export function runtimeNextActionLabel(value: string | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").trim().toLowerCase();
  if (!normalized) return L("generated.waitingForTheAgentToProposeTheNextStep");
  const known: Record<string, string> = {
    external_asset_discovery: "generated.runExternalAssetDiscovery",
    passive_discovery: "generated.runPassiveDiscovery",
    asset_approval: "generated.waitingForAssetApproval",
    web_surface_probe: "generated.probeWebAttackSurface",
    handoff_preview: "generated.previewHostHandoff.28a5e9c2",
    host_handoff: "generated.createHostRun",
    host_context_bootstrap: "generated.prepareHostContext.f830891f",
    l1_service_recheck: "generated.recheckPortsAndServices",
    l2_hypothesis_generation: "generated.generateVulnerabilityHypotheses",
    l3_safe_validation: "generated.runSafeValidation",
    poc_strategy_selection: "generated.selectPocStrategy",
    host_high_risk_gate: "generated.waitingForHighRiskApproval",
    command_primitive: "generated.validateCommandPrimitive",
  };
  if (known[normalized]) return L(known[normalized]);
  if (normalized.includes("ownership/risk") || normalized.includes("approve in-scope assets")) {
    return L("generated.reviewOwnershipAndRiskFlagsThenApproveInScopeAssets");
  }
  if (normalized.includes("proof-loop") && normalized.includes("task")) {
    return L("generated.materializeAndAdvanceRecoverableHostProofLoopTasks");
  }
  if (
    normalized.includes("start prepared host runs") ||
    normalized.includes("monitor host runs") ||
    normalized.includes("configure the model provider") ||
    normalized.includes("operator forked runtime session") ||
    normalized.includes("operator paused runtime session") ||
    normalized.includes("operator continued runtime session")
  ) {
    return conversationNextActionLabel(String(value), L);
  }
  if (normalized.includes("web surface") || normalized.includes("web/api")) {
    return L("generated.continueWebApiSurfaceAssessmentAndReviewCandidates");
  }
  // Platform-authored loop bookkeeping: the control plane writes this exact
  // sentence on every tool-loop turn and it is not model output, so the UI
  // renders the localized form instead of the raw English payload.
  if (normalized.startsWith("continue the llm tool loop")) {
    return L("generated.platformNextActionLlmToolLoop");
  }
  if (normalized.includes("waiting") || normalized.includes("await")) return L("task.next.waiting");
  if (normalized.includes("blocked")) return L("task.next.blocked");
  const raw = String(value);
  return compact(raw.replace(/_/g, " "), 160);
}

export function blockerLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").trim().toLowerCase();
  const known: Record<string, string> = {
    missing_model_provider: "generated.missingModelProvider",
    missing_host_model: "generated.missingHostAgentModel",
    waiting_operator: "generated.waitingForOperator.2c71d14c",
    waiting_user: "generated.waitingForOperator.2c71d14c",
    no_approved_assets: "generated.noApprovedAsset",
    no_host_run: "generated.noHostRun",
    evidence_insufficient: "generated.evidenceInsufficient.e0e0056f",
    tool_unavailable: "generated.toolUnavailable",
    budget_exhausted: "generated.budgetExhausted",
  };
  const label = known[normalized];
  if (label) return L(label);
  return compact(String(value).replace(/_/g, " "), 120);
}

export function taskResultWorkspace(task: AgentRuntimeTask): WorkspaceTarget {
  const probe = `${task.phase || ""} ${task.worker_kind || ""} ${task.agent_role || ""} ${task.next_action || ""}`.toLowerCase();
  if (probe.includes("host") || task.host_run_id) return "host";
  if (probe.includes("report")) return "reports";
  if (probe.includes("knowledge")) return "knowledge";
  if (probe.includes("skill")) return "skills";
  if (probe.includes("asset") || probe.includes("surface") || probe.includes("recon") || probe.includes("dns") || probe.includes("validation")) return "assets";
  return "cockpit";
}

import {
  BranchesOutlined,
  EyeOutlined,
  PauseOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  RightOutlined,
} from "@ant-design/icons";
import { Button, Space } from "antd";

import { Badge } from "./ui";
import {
  actionGuidanceLabel,
  actionTitleLabel,
  nextActionLabel,
  phaseLabel,
  platformSummaryLabel,
  runtimeTaskTitleLabel,
} from "./agent-conversation-labels";
import { useI18n } from "../i18n";
import { actionStatusTone, compact, runtimeTaskTone } from "../ui-format";
import { modelRouteLabel } from "../product/model-route";
import { formatCount, formatPercent } from "../product/number-format";
import {
  hostTargetGapLabel,
  hostTargetObligationLabel,
  hostTargetRiskModeLabel,
} from "../product/host-target-session";
import type { AgentRuntimeSession, AgentRuntimeSessionCockpitResponse, AgentRuntimeTask } from "../types";

type RuntimeSessionControl = "pause" | "continue" | "fork";

export function SessionCockpitCard({
  cockpit,
  selectedRuntimeSession,
  selectedRuntimeSessionId,
  setNotice,
  runAction,
  loadSelectedRuntimeSessionCockpit,
  setSelectedRuntimeTaskId,
  focusRuntimeTask,
  onOpenWorkspace,
  loadRuntimeTaskExecutionEnvelope,
  controlSelectedRuntimeSession,
  tickRuntimeWorkerPool,
}: {
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  selectedRuntimeSession?: AgentRuntimeSession | null;
  selectedRuntimeSessionId: string;
  setNotice: (value: string) => void;
  runAction: (action: () => Promise<unknown> | unknown, label?: string) => void;
  loadSelectedRuntimeSessionCockpit: () => Promise<unknown> | unknown;
  setSelectedRuntimeTaskId: (value: string) => void;
  focusRuntimeTask: (task: AgentRuntimeTask) => void;
  onOpenWorkspace: (workspace: string) => void;
  loadRuntimeTaskExecutionEnvelope: (taskId: string) => Promise<unknown> | unknown;
  controlSelectedRuntimeSession: (action: RuntimeSessionControl, sourceTaskId?: string) => Promise<unknown> | unknown;
  tickRuntimeWorkerPool: () => Promise<unknown> | unknown;
}) {
  const { locale, L } = useI18n();

  if (!cockpit) {
    return (
      <div className="callout">
        <p className="muted">
          {L("generated.selectATaskSessionToInspectItsFocusTaskToolObservationsPending")}
        </p>
        <Button
          icon={<ReloadOutlined />}
          disabled={!selectedRuntimeSession}
          onClick={() => runAction(() => loadSelectedRuntimeSessionCockpit(), L("generated.loadSessionStateFailed"))}
        >
          {L("generated.loadSessionState")}
        </Button>
      </div>
    );
  }

  const focus = cockpit.focus_task.task;
  const sessionMatches = cockpit.session.session_id === selectedRuntimeSessionId;
  const operations = new Set(
    cockpit.available_operations.filter((operation) => operation.enabled).map((operation) => operation.operation_id),
  );
  const onlineRunners = cockpit.runners.filter((runner) => runner.online).length;
  const focusWorkerLabel = workerLabel(focus.worker_kind, L);
  const workerPoolTone =
    cockpit.worker_pool.desired_state === "running" ? "ok" : cockpit.worker_pool.desired_state === "paused" ? "warn" : "neutral";

  return (
    <div className="callout">
      <div className="worker-report-head">
        <strong>{L("generated.taskSessionState")}</strong>
        <div className="summary-strip">
          <Badge tone={runtimeTaskTone(focus.status)}>{statusLabel(focus.status, L)}</Badge>
          <Badge tone={cockpit.focus_task.recommended_view === "review" ? "warn" : "neutral"}>
            {recommendedViewLabel(cockpit.focus_task.recommended_view, L)}
          </Badge>
          {cockpit.focus_task.has_active_lease ? <Badge tone="ok">{L("generated.active.204968b5")}</Badge> : null}
          {cockpit.latest_tool_loop ? <Badge tone="ready">{L("generated.turn", { value1: cockpit.latest_tool_loop.turn_index })}</Badge> : null}
          <span>{L("generated.childTaskS", { value1: cockpit.child_tasks.length })}</span>
          <span>{L("generated.evidenceRefS.8e93075f", { value1: cockpit.evidence_count })}</span>
          <span>{L("generated.actionS", { value1: cockpit.actions.length })}</span>
        </div>
      </div>
      {!sessionMatches ? <p className="muted">{L("generated.refreshingTheSelectedSession")}</p> : null}
      <p className="muted">
        <strong>{runtimeTaskTitleLabel(focus.title, L)}</strong> · {focusWorkerLabel}
      </p>
      <p className="muted">
        <strong>{L("generated.next.a430d4df")}</strong>
        {compact(
          cockpitNextActionText(
            cockpit.next_action || focus.next_action || L("generated.loadTheExecutionSummaryContinueNormalExecutionInAgentChatOrUse"),
            cockpit.actions,
            L,
          ),
          260,
        )}
      </p>
      <div className="summary-strip">
        <Badge tone={workerPoolTone}>{L("generated.maintenance")} {executionStateLabel(cockpit.worker_pool.desired_state, L)}</Badge>
        <span>{cockpit.worker_pool.active_lease_count} {L("generated.active.241db2fa")}</span>
        <span>{cockpit.worker_pool.expired_lease_count || 0} {L("generated.expired")}</span>
        <span>{cockpit.worker_pool.stale_runner_count || 0} {L("generated.offlineExecutors")}</span>
        <span>
          {onlineRunners}/{cockpit.runners.length} {L("generated.runnerOnline")}
        </span>
        <span>
          {/* The report's identity is the platform's own id: a technical value, so it is
              marked as one and carries its full form on hover instead of being cut off where
              nobody can read or copy it. */}
          {L("generated.report.f5cb81dc")}{" "}
          {cockpit.report_id ? (
            <code title={cockpit.report_id}>{compact(cockpit.report_id, 28)}</code>
          ) : (
            L("generated.current.d9a5ede4")
          )}
        </span>
        <span>{cockpit.event_count} {L("generated.events")}</span>
      </div>
      {cockpit.worker_pool.recovery_recommendations?.length ? (
        <ul className="compact-list">
          {cockpit.worker_pool.recovery_recommendations.slice(0, 4).map((item) => (
            <li key={item}>
              <Badge tone="warn">{L("generated.recovery")}</Badge> {compact(item, 180)}
            </li>
          ))}
        </ul>
      ) : null}
      {cockpit.latest_observation_feedback ? (
        <div className="callout subtle">
          <div className="worker-report-head">
            <strong>{L("generated.latestToolObservationFeedback")}</strong>
            <div className="summary-strip">
              <Badge tone={runtimeTaskTone(cockpit.latest_observation_feedback.status)}>
                {statusLabel(cockpit.latest_observation_feedback.status || "unknown", L)}
              </Badge>
              {cockpit.latest_observation_feedback.reflection_required ? (
                <Badge tone="warn">{L("generated.reflection.f088a8b2")}</Badge>
              ) : null}
              {cockpit.latest_observation_feedback.judge_required ? <Badge tone="ready">{L("generated.judge.94bf3613")}</Badge> : null}
              {cockpit.latest_observation_feedback.failure_category ? (
                <Badge tone="warn">{failureCategoryLabel(cockpit.latest_observation_feedback.failure_category, L)}</Badge>
              ) : null}
            </div>
          </div>
          <p className="muted">
            {compact(
              cockpit.latest_observation_feedback.summary
                ? observationSummaryText(cockpit.latest_observation_feedback.summary, L)
                : L("generated.thisSessionHasStructuredFeedbackButTheSummaryIsEmpty"),
              220,
            )}
          </p>
          {cockpit.latest_observation_feedback.next_action ? (
            <p className="muted">
              <strong>{L("generated.feedbackNext")}</strong>
              {compact(nextActionLabel(cockpit.latest_observation_feedback.next_action, L), 220)}
            </p>
          ) : null}
          <div className="summary-strip">
            <span>{cockpit.latest_observation_feedback.evidence_refs.length} {L("generated.evidenceRefs")}</span>
            <span>{cockpit.latest_observation_feedback.tool_result_resource_refs.length} {L("generated.toolResults")}</span>
          </div>
        </div>
      ) : null}
      {cockpit.target_session ? (
        <TargetSessionPanel targetSession={cockpit.target_session} L={L} />
      ) : null}
      <div className="callout subtle">
        <div className="worker-report-head">
          <strong>{L("generated.contextConnectors")}</strong>
          <div className="summary-strip">
            <Badge tone={cockpit.context_connectors.operator_intake_plan_id ? "ok" : "neutral"}>
              {L("generated.intake")} {cockpit.context_connectors.operator_intake_plan_id ? L("generated.loaded") : L("generated.none")}
            </Badge>
            <Badge tone={cockpit.context_connectors.context_overflow_state === "ok" ? "ok" : "warn"}>
              {L("generated.context")} {contextStateLabel(cockpit.context_connectors.context_overflow_state, L)}
            </Badge>
            <Badge tone={cockpit.context_connectors.context_cache_enabled ? "ok" : "neutral"}>
              {L("generated.cache")} {cockpit.context_connectors.context_cache_enabled ? L("generated.on") : L("generated.off")}
            </Badge>
          </div>
        </div>
        <p className="muted">
          {L("generated.modelRoute.efd5d8e6")} {compact(modelRouteLabel(cockpit.context_connectors.model_route || cockpit.session.model_route) || L("generated.default"), 80)} · {L("generated.knowledge.09bc0958")}{" "}
          {contextModeLabel(cockpit.context_connectors.knowledge_default, L)} / {L("generated.networkContext")}{" "}
          {networkModeLabel(cockpit.context_connectors.network_context_default, L)} / {L("generated.skills.93f1aa3e")}{" "}
          {contextModeLabel(cockpit.context_connectors.skill_loading_default, L)}
        </p>
        {cockpit.context_connectors.operator_goal ? (
          <p className="muted">{L("generated.goal")}{compact(cockpit.context_connectors.operator_goal, 220)}</p>
        ) : null}
        <div className="summary-strip">
          <span>{cockpit.context_connectors.active_knowledge_source_count} {L("generated.knowledge.09bc0958")}</span>
          <span>{cockpit.context_connectors.approved_skill_count} {L("generated.skills.93f1aa3e")}</span>
          <span>{cockpit.context_connectors.retrieved_knowledge_ref_count} {L("generated.retrievedRefs")}</span>
          <span>{cockpit.context_connectors.loaded_skill_ref_count} {L("generated.loadedSkills.e5fa60ae")}</span>
        </div>
        {cockpit.navigation_targets.length ? (
          <div className="summary-strip">
            {cockpit.navigation_targets.slice(0, 8).map((target) => {
              const label = navigationTargetLabel(target.target_id, target.label, L);
              return (
                <Button
                  key={target.target_id}
                  size="small"
                  disabled={!target.enabled}
                  title={navigationTargetReason(target.target_id, target.reason, L)}
                  onClick={() => {
                    setSelectedRuntimeTaskId(focus.task_id);
                    focusRuntimeTask(focus);
                    onOpenWorkspace(workspaceForNavigationPanel(target.panel));
                    setNotice(L("generated.text.51dbfb5e", { value1: label, value2: target.endpoint }));
                  }}
                >
                  {label}
                </Button>
              );
            })}
          </div>
        ) : null}
      </div>
      {cockpit.latest_tool_loop ? (
        <p className="muted">
          {L("generated.latestToolObservation")}{compact(cockpit.latest_tool_loop.summary || cockpit.latest_tool_loop.chosen_action, 220)}
          {cockpit.latest_tool_loop.reflection_required ? L("generated.reflectionRequired") : ""}
          {cockpit.latest_tool_loop.judge_required ? L("generated.evidenceJudgeRequired.0ec83c64") : ""}
        </p>
      ) : (
        <p className="muted">{L("generated.noToolObservationYetNormalTasksProduceObservationsThroughAgentWorkerDiagnostics")}</p>
      )}
      {cockpit.warnings.length ? (
        <ul className="compact-list">
          {cockpit.warnings.slice(0, 4).map((warning) => (
            <li key={warning}>
              <Badge tone="warn">{L("generated.hint")}</Badge> {compact(runtimeGuidanceText(warning, L), 180)}
            </li>
          ))}
        </ul>
      ) : null}
      {cockpit.actions.length ? (
        <ul className="compact-list">
          {cockpit.actions.slice(0, 3).map((action) => (
            <li key={action.action_id}>
              <Badge tone={actionStatusTone(action.status)}>{statusLabel(action.status, L)}</Badge>{" "}
              <strong title={action.title}>{compact(actionTitleLabel(action.action_type, action.title, L), 80)}</strong>
              <br />
              <span className="muted" title={action.operator_action}>
                {compact(actionGuidanceLabel(action.action_type, action.operator_action, L), 180)}
              </span>
            </li>
          ))}
        </ul>
      ) : null}
      <Space className="button-row" wrap>
        <Button type="primary" icon={<ReloadOutlined />} onClick={() => runAction(() => loadSelectedRuntimeSessionCockpit(), L("generated.refreshSessionStateFailed"))}>
          {L("generated.refreshSessionState")}
        </Button>
        <Button
          icon={<RightOutlined />}
          onClick={() => {
            setSelectedRuntimeTaskId(focus.task_id);
            focusRuntimeTask(focus);
          }}
        >
          {L("generated.selectFocusTask")}
        </Button>
        <Button
          icon={<EyeOutlined />}
          disabled={!operations.has("load_agent_envelope")}
          onClick={() => runAction(() => loadRuntimeTaskExecutionEnvelope(focus.task_id), L("generated.loadExecutionSummaryFailed"))}
        >
          {L("generated.loadExecutionSummary")}
        </Button>
        <Button icon={<PauseOutlined />} disabled={!operations.has("pause_session")} onClick={() => runAction(() => controlSelectedRuntimeSession("pause"), L("generated.pauseSessionFailed"))}>
          {L("generated.pause")}
        </Button>
        <Button
          type={operations.has("continue_session") ? "primary" : "default"}
          icon={<PlayCircleOutlined />}
          disabled={!operations.has("continue_session")}
          onClick={() => runAction(() => controlSelectedRuntimeSession("continue"), L("generated.continueSessionFailed"))}
        >
          {L("generated.continue.e52f972c")}
        </Button>
        <Button
          icon={<BranchesOutlined />}
          disabled={!operations.has("fork_session")}
          onClick={() => runAction(() => controlSelectedRuntimeSession("fork", focus.task_id), L("generated.forkSessionFailed"))}
        >
          {L("generated.forkHere")}
        </Button>
        <Button disabled={!operations.has("tick_worker_pool")} onClick={() => runAction(tickRuntimeWorkerPool, L("generated.advanceMaintenanceExecutionFailed"))}>
          {L("generated.maintenanceTick")}
        </Button>
        <Button
          onClick={() => {
            setSelectedRuntimeTaskId(focus.task_id);
            focusRuntimeTask(focus);
            onOpenWorkspace(cockpit.actions.length ? "runtime" : "reports");
          }}
        >
          {cockpit.actions.length
            ? L("generated.openActionQueue")
            : L("generated.openEvidenceReport")}
        </Button>
      </Space>
    </div>
  );
}

function TargetSessionPanel({
  targetSession,
  L,
}: {
  targetSession: NonNullable<AgentRuntimeSessionCockpitResponse["target_session"]>;
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
}) {
  return (
    <div className="callout subtle">
      <div className="worker-report-head">
        <strong>{L("ui.targetSession")}</strong>
        <div className="summary-strip">
          <Badge tone={runtimeTaskTone(targetSession.status)}>{statusLabel(targetSession.status, L)}</Badge>
          {targetSession.phase ? <Badge tone="neutral">{phaseLabel(targetSession.phase, L)}</Badge> : null}
          <span>{hostTargetRiskModeLabel(targetSession.risk_mode, L)}</span>
          <span>
            {targetSession.accepted_finding_count} {L("ui.acceptedFindings")}
          </span>
          <span>
            {targetSession.open_obligation_count} {L("ui.openObligations")}
          </span>
          <span>
            {targetSession.input_point_count} {L("ui.inputUnits")} ·{" "}
            {targetSession.unreviewed_input_unit_count} {L("ui.unreviewedInputUnits")}
          </span>
          <span>
            {targetSession.discovered_endpoint_count} {L("ui.surfaceEndpoints")} ·{" "}
            {targetSession.unvisited_endpoint_count} {L("ui.unvisitedEndpoints")}
          </span>
          {targetSession.unresolved_durable_mutation_count > 0 ? (
            <span>
              {targetSession.unresolved_durable_mutation_count} {L("ui.unresolvedCleanup")}
            </span>
          ) : null}
          <span>
            {targetSession.settlement_complete
              ? L("ui.settlementComplete")
              : `${targetSession.settlement_debt_count} ${L("ui.settlementDebt")}`}
          </span>
        </div>
      </div>
      <p className="muted">
        <code title={targetSession.target}>{targetSession.target || "target: unknown"}</code>
        {" · "}
        {L("ui.targetSessionHint")}
      </p>
      <div className="summary-strip">
        <span>
          {targetSession.budget.model_calls} {L("ui.modelCalls")} · {targetSession.budget.tool_calls}{" "}
          {L("ui.toolCalls")}
        </span>
        <span>
          {L("ui.cacheHitRate")} {formatPercent(targetSession.budget.cache_hit_rate)}
        </span>
        <span>
          {L("ui.uncachedTokens")} {formatCount(targetSession.budget.uncached_prompt_tokens)}
        </span>
        <span>${targetSession.budget.cost_usd.toFixed(4)}</span>
      </div>
      {targetSession.hypotheses.length ? (
        <ul className="compact-list">
          {targetSession.hypotheses.slice(0, 4).map((hypothesis) => (
            <li key={hypothesis.hypothesis_id}>
              <Badge tone={runtimeTaskTone(hypothesis.status)}>{statusLabel(hypothesis.status, L)}</Badge>{" "}
              <strong>
                {hypothesis.claim_class
                  ? hostTargetObligationLabel(hypothesis.claim_class, "", L)
                  : L("ui.targetHypotheses")}
              </strong>{" "}
              {compact(hypothesis.statement || hypothesis.hypothesis_id, 180)}
            </li>
          ))}
        </ul>
      ) : null}
      {targetSession.obligations.length ? (
        <ul className="compact-list">
          {targetSession.obligations.slice(0, 6).map((obligation) => (
            <li key={obligation.claim_id}>
              <Badge tone={runtimeTaskTone(obligation.status)}>{statusLabel(obligation.status, L)}</Badge>{" "}
              <strong>{hostTargetObligationLabel(obligation.claim_class, obligation.claim_kind, L)}</strong>{" "}
              {compact(obligation.target, 120)}
              {obligation.missing.length ? (
                <span className="muted">
                  {" · "}
                  {compact(
                    obligation.missing.map((gap) => hostTargetGapLabel(gap, L)).join(", "),
                    140,
                  )}
                </span>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {targetSession.experiments.length ? (
        <ul className="compact-list">
          {targetSession.experiments.slice(0, 3).map((experiment) => (
            <li key={experiment.event_id}>
              <Badge tone={runtimeTaskTone(experiment.status)}>
                {experiment.status ? statusLabel(experiment.status, L) : L("ui.observed")}
              </Badge>{" "}
              {compact(experiment.summary || L("ui.experiments"), 220)}
            </li>
          ))}
        </ul>
      ) : null}
      <div className="summary-strip">
        <span>
          {targetSession.evidence_count || targetSession.evidence.length} {L("ui.targetEvidence")}
        </span>
        <span>
          {targetSession.subagents.length} {L("ui.activeSubagents")}
        </span>
        <span>
          {targetSession.loaded_skill_count || targetSession.loaded_skills.length} {L("ui.loadedSkills")}
        </span>
        {targetSession.gaps.slice(0, 4).map((gap) => (
          <Badge key={gap} tone="warn">
            {L("ui.targetGaps")}: {compact(hostTargetGapLabel(gap, L), 48)}
          </Badge>
        ))}
      </div>
      {targetSession.loaded_skills.length ? (
        <ul className="compact-list">
          {targetSession.loaded_skills.slice(0, 3).map((skill) => (
            <li key={skill.name}>
              <strong>{skill.name}</strong>{" "}
              <span className="muted">{compact(skill.summary, 160)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function workspaceForNavigationPanel(panel: string): string {
  if (panel === "knowledge") return "knowledge";
  if (panel === "skills") return "skills";
  if (panel === "evidence" || panel === "report") return "reports";
  if (panel === "recovery") return "host";
  return "runtime";
}

function navigationTargetLabel(
  targetId: string,
  fallback: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const labels: Record<string, string> = {
    focus_task: "generated.focusTask",
    tool_loop: "generated.toolObservations.34e3078d",
    action_queue: "generated.humanGates",
    evidence: "generated.evidence.07354d54",
    knowledge: "generated.knowledge.09bc0958",
    skills: "generated.skills.93f1aa3e",
    report: "generated.report",
    recovery: "generated.recovery.21c2af82",
    session_branch: "session.cockpit.branchCheckpoint",
  };
  const label = labels[targetId];
  return label ? L(label) : fallback || targetId.replace(/_/g, " ");
}

function navigationTargetReason(
  targetId: string,
  fallback: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const reasons: Record<string, string> = {
    focus_task: "generated.inspectTheCurrentTaskStatusBlockersAndRecoveryEntry",
    tool_loop: "generated.reviewToolCallSummariesObservationsAndFailureAttribution",
    action_queue: "generated.handleActionsThatRequireOperatorConfirmation",
    evidence: "generated.reviewEvidenceBoundToThisTask",
    knowledge: "generated.reviewOrLoadKnowledgeForThisTask",
    skills: "generated.reviewOrLoadSkillsForThisTask",
    report: "generated.openTheCurrentReportAndEvidenceAppendix",
    recovery: "generated.openCheckpointRecoveryAndForkControls",
    session_branch: "session.cockpit.branchCheckpointReason",
  };
  const reason = reasons[targetId];
  return reason ? L(reason) : fallback;
}

function runtimeGuidanceText(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const text = String(value || "").trim();
  if (!text) {
    return "";
  }
  if (text.startsWith("Continue the session when the operator is ready")) {
    return L("runtime.guidance.continueSession");
  }
  if (text.startsWith("Review Action Queue item")) {
    return L("runtime.guidance.reviewAction", { action: text.replace(/^Review Action Queue item\s*/i, "").replace(/:\s*/, " — ") });
  }
  if (text.startsWith("Load the Agent execution envelope")) {
    return L("runtime.guidance.loadEnvelope");
  }
  if (text.startsWith("Monitor runner heartbeat")) {
    return L("runtime.guidance.monitorRunner");
  }
  if (text.startsWith("Session is paused")) {
    return L("runtime.guidance.paused");
  }
  if (text.startsWith("Focus task has")) {
    const count = /Focus task has\s+(\d+)/i.exec(text)?.[1] || "";
    return L("runtime.guidance.blockers", { count: count || "0" });
  }
  if (text.startsWith("Latest tool-loop turn requested reflection")) {
    return L("runtime.guidance.reflection");
  }
  if (text.startsWith("Latest tool-loop turn requested Evidence Judge")) {
    return L("runtime.guidance.evidenceJudge");
  }
  if (text.startsWith("Worker Pool is running but no online runner")) {
    return L("runtime.guidance.runnerOffline");
  }
  if (text.startsWith("Action Queue has user decisions pending")) {
    return L("runtime.guidance.pendingDecision");
  }
  if (text.startsWith("Runtime context window is")) {
    const state = /Runtime context window is\s+([^;]+)/i.exec(text)?.[1] || "";
    return L("runtime.guidance.contextWindow", { state: state || L("generated.needsAttention") });
  }
  // The platform and the model also write free-form next-action sentences that
  // this function does not enumerate.  Falling straight through to the raw
  // value printed those in English next to an otherwise Chinese console; the
  // shared next-action table already knows most of them, and returns the text
  // unchanged when it does not.
  return nextActionLabel(text, L);
}

/**
 * The cockpit next action can reference an action-queue item by id.  Resolve
 * it against the action list so the operator sees the localized action title
 * instead of an internal id plus the raw English guidance text.
 */
function cockpitNextActionText(
  value: string,
  actions: { action_id: string; action_type: string; title: string }[],
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const match = /^Review Action Queue item\s+([^:]+):\s*(.*)$/i.exec(String(value || "").trim());
  if (match) {
    const actionId = match[1].trim();
    const action = actions.find((item) => item.action_id === actionId);
    const label = action
      ? actionTitleLabel(action.action_type, action.title, L)
      : L("session.cockpit.actionRef", { value1: actionId.slice(-8) });
    return L("runtime.guidance.reviewAction", { action: label });
  }
  return runtimeGuidanceText(value, L);
}

/**
 * Observation feedback summaries can arrive as the raw agent envelope JSON
 * (`{"thought_summary": "..."}`); extract the human-readable field instead of
 * rendering the blob.
 */
function observationSummaryText(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const text = String(value || "").trim();
  const platformSummary = platformSummaryLabel(text, L);
  if (platformSummary !== text) return platformSummary;
  if (!text.startsWith("{")) return text;
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    const candidate =
      parsed.thought_summary || parsed.summary || parsed.message || parsed.error || parsed.next_action;
    if (typeof candidate === "string" && candidate.trim()) return candidate.trim();
    return L("generated.thisSessionHasStructuredFeedbackButTheSummaryIsEmpty");
  } catch {
    // The stored envelope is often truncated to a bounded length, so it is not
    // always valid JSON; pull the readable field out of the truncated prefix.
    const match = /"(?:thought_summary|summary|message|error)"\s*:\s*"((?:[^"\\]|\\.)*)/.exec(text);
    if (match) {
      const decoded = match[1].replace(/\\n/g, " ").replace(/\\"/g, '"').replace(/\\\\/g, "\\").trim();
      if (decoded) return decoded;
    }
    return text;
  }
}

function statusLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    planned: "generated.planned.ce62d42c",
    ready: "generated.ready.a30bca2a",
    running: "generated.running.145ef09c",
    waiting_user: "generated.waitingUser",
    awaiting_user: "session.cockpit.actionStatus.awaiting_user",
    ready_for_retry: "session.cockpit.actionStatus.ready_for_retry",
    proposed: "session.cockpit.actionStatus.proposed",
    superseded: "session.cockpit.actionStatus.superseded",
    rejected: "session.cockpit.actionStatus.rejected",
    blocked: "generated.blocked.7beb71d1",
    deferred: "generated.deferred.10120c46",
    completed: "generated.completed.522d802f",
    failed: "generated.failed.a15f8ba3",
    cancelled: "generated.cancelled.ae345620",
    paused: "generated.interrupted.f2acde95",
    unknown: "generated.unknown",
  };
  const normalized = String(value || "unknown").toLowerCase();
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

function recommendedViewLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    execute: "generated.readyToExecute",
    review: "generated.needsReview.c6642ee2",
    recover: "generated.needsRecovery",
    complete: "generated.complete",
  };
  const normalized = String(value || "").toLowerCase();
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ") || "-";
}

function executionStateLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  // The worker pool's own closed set (`agent_worker.worker_pool.desired_state`).  `disabled`
  // was missing, so a Chinese console read "维护执行 disabled"; `idle`/`stopped`/`manual`
  // were here but are not states this field can hold.  A guard compares the table against
  // the control plane's Literal.
  const labels: Record<string, string> = {
    running: "generated.running.145ef09c",
    paused: "generated.paused.f159f702",
    disabled: "generated.disabled",
  };
  const normalized = String(value || "disabled").toLowerCase();
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

function contextStateLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    ok: "generated.ok",
    within_budget: "generated.withinBudget",
    overflow: "generated.compressed",
    compressed: "generated.compressed",
    unknown: "generated.unknown",
  };
  const normalized = String(value || "unknown").toLowerCase();
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

function contextModeLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    auto: "generated.auto",
    default: "generated.default",
    enabled: "generated.enabled",
    disabled: "generated.disabled",
    recommend: "generated.recommend.b0a4059f",
    manual: "generated.manual.5886fb97",
  };
  const normalized = String(value || "default").toLowerCase();
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

function networkModeLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "builtin").toLowerCase();
  if (normalized.includes("direct_http") || normalized.includes("builtin")) {
    return L("generated.builtInWebpageRetrieval");
  }
  return contextModeLabel(normalized, L);
}

function failureCategoryLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    dependency_missing: "generated.dependencyMissing",
    target_unreachable: "generated.targetUnreachable",
    auth_failed: "generated.authFailed",
    tool_misuse: "generated.toolMisuse",
    evidence_insufficient: "generated.evidenceInsufficient",
  };
  const normalized = String(value || "").toLowerCase();
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

function workerLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    supervisor: "generated.supervisor",
    passive_recon: "generated.passiveRecon",
    dns_ownership: "generated.ownership",
    web_surface: "generated.webSurface",
    technology_waf: "generated.technologyWaf",
    safe_validation: "generated.safeValidation",
    host_handoff: "generated.hostHandoff",
    host_pentest: "generated.hostPentest",
    knowledge_retriever: "generated.knowledgeRetriever",
    skill_loader: "generated.skillLoader",
    skill_distiller: "generated.skillDistiller.0ee4ed89",
    skill_reviewer: "generated.skillReviewer",
    evidence_judge: "generated.evidenceJudge.0c120744",
  };
  const normalized = String(value || "").toLowerCase();
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ") || "-";
}

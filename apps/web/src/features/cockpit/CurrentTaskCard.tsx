import { DeploymentUnitOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Tooltip } from "antd";

import { Badge, Empty } from "../../components/ui";
import { cleanText, isRunFinished, journeyStageIndex, nextActionLabel, phaseLabel, roleLabel, statusLabel } from "../../components/agent-conversation-utils";
import { compact, runtimeTaskTone } from "../../ui-format";
import type {
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  AgentEvent,
  FlowStateResponse,
} from "../../types";
import type { Localizer } from "./cockpitTypes";
import { getSessionDisplayStatus, hasLiveTaskExecution } from "./session-control-capabilities";
import { hostTargetGapLabel, hostTargetObligationLabel } from "../../product/host-target-session";

export function CurrentTaskCard({
  L,
  modelConfigured,
  currentSessionTitle,
  runtime,
  flowState,
  cockpit,
  selectedRuntimeSession,
  focusTask,
  events,
  waitingCount,
  missionStatus,
  attentionSummary,
  onOpenWorkspace,
  onPrepareHandoff,
  onRefresh,
}: {
  L: Localizer;
  modelConfigured: boolean;
  currentSessionTitle: string;
  runtime: AgentRuntimeSnapshot | null;
  flowState: FlowStateResponse | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  selectedRuntimeSession: AgentRuntimeSession | null;
  focusTask: AgentRuntimeTask | null;
  events: AgentEvent[];
  waitingCount: number;
  missionStatus?: string;
  attentionSummary?: string;
  onOpenWorkspace: (workspace: string) => void;
  onPrepareHandoff?: (assetIds: string[]) => void;
  onRefresh: () => void;
  onLoadCockpit: () => void;
  onLoadEnvelope: (taskId?: string) => void;
}) {
  const phase =
    cockpit?.host_phase ||
    flowState?.current_phase ||
    runtime?.current_phase ||
    cockpit?.focus_task?.task?.phase ||
    focusTask?.phase ||
    focusTask?.worker_kind ||
    "";
  const executing = hasLiveTaskExecution(focusTask, Boolean(cockpit?.focus_task?.has_active_lease));
  let status = getSessionDisplayStatus({
    session: selectedRuntimeSession,
    task: focusTask,
    waitingForUser: waitingCount > 0,
    cockpitHasActiveLease: Boolean(cockpit?.focus_task?.has_active_lease),
    missionStatus,
    authoritativeStatus: cockpit?.product_status,
  });
  const terminalEventTypes = new Set(["report.generated", "stage1.summary", "host_run.completed"]);
  const activeEventTypes = new Set(["agent_runtime.task_created", "agent_runtime.task_leased", "agent_runtime.model_call_started", "agent_runtime.tool_call_started", "agent_runtime.host_stage_run_started"]);
  let lastTerminalIndex = -1;
  events.forEach((event, index) => {
    if (terminalEventTypes.has(event.event_type)) lastTerminalIndex = index;
  });
  const hasTerminalProjection =
    lastTerminalIndex >= 0 &&
    !events.slice(lastTerminalIndex + 1).some((event) => activeEventTypes.has(event.event_type));
  if (["ready", "planned", "queued", "not_started"].includes(status) && hasTerminalProjection && !executing && waitingCount === 0) {
    status = "completed";
  }
  const agentRole = phase.includes("host")
    ? "host_pentest"
    : focusTask?.agent_role || selectedRuntimeSession?.agent_role || "supervisor";
  const flowNextAction =
    flowState?.current_phase === "stage2_handoff" && flowState.ready_for_handoff
      ? "handoffs:preview"
      : "";
  const handoffAssetIds = flowState?.current_phase === "stage2_handoff" && flowState.ready_for_handoff
    ? flowState.handoff_ready_asset_ids || []
    : [];
  const selectedTargetRoutes =
    flowState?.current_phase === "stage2_handoff" && flowState.ready_for_handoff
      ? flowState.selected_target_routes || []
      : [];
  // A finished run has no next step.  The chain below used to answer "what next" from the
  // engagement's last recorded action and from `recommended_actions[0]`, neither of which
  // knows the run is over, so a completed task still showed an instruction to follow --
  // the sync anomaly the reviewer hit.  Something that still needs the operator
  // (`attentionSummary`) keeps its place; everything else ends.
  const finished = isRunFinished(status);
  const failed = String(status || "").trim().toLowerCase() === "failed";
  const failureRecoveryAction =
    failed && cockpit?.session?.host_run_id
      ? `inspect_host_run_recovery:${cockpit.session.host_run_id}`
      : "";
  const nextAction = modelConfigured
    ? nextActionLabel(
        attentionSummary ||
          (failed
            ? failureRecoveryAction ||
              (cockpit?.focus_task?.task?.phase === phase ? cockpit?.next_action : "") ||
              focusTask?.next_action ||
              (flowState?.recommended_actions?.length ? flowState.recommended_actions[0] : "")
            : finished
              ? ""
              : flowNextAction ||
                (cockpit?.focus_task?.task?.phase === phase ? cockpit?.next_action : "") ||
                focusTask?.next_action ||
                (flowState?.recommended_actions?.length ? flowState.recommended_actions[0] : "")),
        L,
      )
    : L("settings.action.providerRouteMissing");
  const targetSession = cockpit?.target_session;
  const evidenceCount =
    targetSession?.evidence_count ||
    targetSession?.evidence?.length ||
    cockpit?.evidence_count ||
    focusTask?.evidence_refs?.length ||
    0;
  const activeStageIndex = journeyStageIndex(phase, true, true);
  const stages = [
    { label: L("generated.plan"), workspace: "cockpit" },
    { label: L("generated.assetDiscovery"), workspace: "assets" },
    { label: L("generated.webApproval"), workspace: "assets" },
    { label: L("generated.hostPentest"), workspace: "host" },
    { label: L("generated.reportReuse"), workspace: "reports" },
  ];

  return (
    <section className="inspector-card active-session-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("generated.currentTest")}</p>
          <h3>{currentSessionTitle ? compact(cleanText(currentSessionTitle), 46) : L("generated.noTestCreated")}</h3>
        </div>
        <Badge tone={!modelConfigured ? "warn" : status ? runtimeTaskTone(status) : "neutral"}>
          {!modelConfigured ? L("generated.configureTheModel") : status ? statusLabel(status, L) : L("generated.new")}
        </Badge>
      </div>
      {runtime || selectedRuntimeSession || focusTask ? (
        <>
          <div className="inspector-metrics task-state-metrics">
            <span><strong>{phaseLabel(phase, L)}</strong>{L("generated.stage")}</span>
            <span><strong>{roleLabel(agentRole, L)}</strong>{L("generated.agent")}</span>
            <span><strong>{evidenceCount}</strong>{L("generated.evidence.fe46ceba")}</span>
          </div>
          {targetSession ? (
            <div className="task-handoff-batch">
              <p className="task-handoff-batch-title">
                {L("ui.targetSession")} · {compact(targetSession.target, 64)}
              </p>
              <div className="summary-strip">
                <Badge tone={runtimeTaskTone(targetSession.status)}>{statusLabel(targetSession.status, L)}</Badge>
                <span>{targetSession.open_obligation_count} {L("ui.openObligations")}</span>
                <span>{targetSession.accepted_finding_count} {L("ui.acceptedFindings")}</span>
                <span>{targetSession.evidence_count || targetSession.evidence.length} {L("ui.targetEvidence")}</span>
                <span>{targetSession.input_point_count} {L("ui.inputUnits")} · {targetSession.unreviewed_input_unit_count} {L("ui.unreviewedInputUnits")}</span>
                <span>{targetSession.discovered_endpoint_count} {L("ui.surfaceEndpoints")} · {targetSession.unvisited_endpoint_count} {L("ui.unvisitedEndpoints")}</span>
                {targetSession.unresolved_durable_mutation_count > 0 ? (
                  <span>{targetSession.unresolved_durable_mutation_count} {L("ui.unresolvedCleanup")}</span>
                ) : null}
                <span>{targetSession.settlement_complete ? L("ui.settlementComplete") : `${targetSession.settlement_debt_count} ${L("ui.settlementDebt")}`}</span>
                <span>{targetSession.subagents.length} {L("ui.activeSubagents")}</span>
              </div>
              {targetSession.obligations.length ? (
                <ul>
                  {targetSession.obligations.slice(0, 3).map((obligation) => (
                    <li key={obligation.claim_id}>
                      <strong>{hostTargetObligationLabel(obligation.claim_class, obligation.claim_kind, L)}</strong>
                      <span> · {statusLabel(obligation.status, L)} · </span>
                      <span>
                        {obligation.missing.length
                          ? compact(
                              obligation.missing
                                .map((gap) => hostTargetGapLabel(gap, L))
                                .join(", "),
                              72,
                            )
                          : compact(obligation.target, 72)}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : null}
          <div className="current-next-action">
            <small>{L("generated.next")}</small>
            <p>
              {compact(
                nextAction
                  ? nextActionLabel(nextAction, L)
                  : failed
                    ? L("cockpit.activity.failedDetail")
                    : finished
                    ? L("generated.runFinishedNothingToDo")
                    : L("generated.waitingForTheAgentToProposeTheNextStep"),
                120,
              )}
            </p>
            {handoffAssetIds.length && !waitingCount && onPrepareHandoff ? (
              <Button
                type="primary"
                icon={<DeploymentUnitOutlined />}
                onClick={() => onPrepareHandoff(handoffAssetIds)}
              >
                {L("generated.previewHostHandoff")}
              </Button>
            ) : null}
            {failed ? (
              <Button icon={<ReloadOutlined />} onClick={() => onOpenWorkspace("host")}>
                {L("cockpit.activity.openHostRecovery")}
              </Button>
            ) : null}
            {selectedTargetRoutes.length ? (
              <div className="task-handoff-batch">
                <p className="task-handoff-batch-title">
                  {L("generated.handoffBatchTitle", {
                    count: String(selectedTargetRoutes.length),
                  })}
                </p>
                <ul>
                  {selectedTargetRoutes.slice(0, 8).map((route) => (
                    <li key={`${route.asset_id}:${route.lane}`}>
                      <Tooltip title={route.asset_id}>
                        <strong>{route.label || route.asset_id}</strong>
                      </Tooltip>
                      <span>{route.lane ? L(`generated.disposalLane.${route.lane}`) : L("generated.disposalLaneUnrecorded")}</span>
                      <span>{route.reason || L("generated.disposalReasonUnrecorded")}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
          <ol className="task-stage-track" aria-label={L("generated.globalTaskProgress")}>
            {stages.map((stage, index) => (
              <li key={stage.label} className={`${index < activeStageIndex ? "done" : ""} ${index === activeStageIndex ? "active" : ""} ${index === activeStageIndex && waitingCount ? "waiting" : ""}`}>
                <Button type="text" onClick={() => onOpenWorkspace(stage.workspace)}>
                  <span>{index < activeStageIndex ? "✓" : index + 1}</span>
                  <strong>{stage.label}</strong>
                  {index === activeStageIndex && waitingCount ? <Badge tone="warn">{waitingCount}</Badge> : null}
                </Button>
              </li>
            ))}
          </ol>
        </>
      ) : (
        <Empty>{L("generated.afterCreationThisCardShowsOnlyStageAgentStatusAndNextAction")}</Empty>
      )}
      <Button type="link" icon={<ReloadOutlined />} className="inspector-refresh" onClick={onRefresh}>{L("generated.refreshStatus")}</Button>
    </section>
  );
}

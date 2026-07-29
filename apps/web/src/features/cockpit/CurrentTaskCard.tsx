import { DeploymentUnitOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button } from "antd";

import { Badge, Empty } from "../../components/ui";
import { cleanText, journeyStageIndex, nextActionLabel, phaseLabel, roleLabel, statusLabel } from "../../components/agent-conversation-utils";
import { compact, runtimeTaskTone } from "../../ui-format";
import type {
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  FlowStateResponse,
} from "../../types";
import type { Localizer } from "./cockpitTypes";
import { getSessionDisplayStatus } from "./session-control-capabilities";

export function CurrentTaskCard({
  L,
  modelConfigured,
  currentSessionTitle,
  runtime,
  flowState,
  cockpit,
  selectedRuntimeSession,
  focusTask,
  waitingCount,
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
  waitingCount: number;
  attentionSummary?: string;
  onOpenWorkspace: (workspace: string) => void;
  onPrepareHandoff?: (assetIds: string[]) => void;
  onRefresh: () => void;
  onLoadCockpit: () => void;
  onLoadEnvelope: (taskId?: string) => void;
}) {
  const phase = flowState?.current_phase || runtime?.current_phase || cockpit?.focus_task?.task?.phase || focusTask?.phase || focusTask?.worker_kind || "";
  const status = getSessionDisplayStatus({
    session: selectedRuntimeSession,
    task: focusTask,
    waitingForUser: waitingCount > 0,
    cockpitHasActiveLease: Boolean(cockpit?.focus_task?.has_active_lease),
  });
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
  const nextAction = modelConfigured
    ? attentionSummary || flowNextAction || (cockpit?.focus_task?.task?.phase === phase ? cockpit?.next_action : "") || focusTask?.next_action || flowState?.recommended_actions[0] || ""
    : L("settings.action.providerRouteMissing");
  const evidenceCount = cockpit?.evidence_count || focusTask?.evidence_refs?.length || 0;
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
          <div className="current-next-action">
            <small>{L("generated.next")}</small>
            <p>{compact(nextAction ? nextActionLabel(nextAction, L) : L("generated.waitingForTheAgentToProposeTheNextStep"), 120)}</p>
            {handoffAssetIds.length && !waitingCount && onPrepareHandoff ? (
              <Button
                type="primary"
                icon={<DeploymentUnitOutlined />}
                onClick={() => onPrepareHandoff(handoffAssetIds)}
              >
                {L("generated.previewHostHandoff")}
              </Button>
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

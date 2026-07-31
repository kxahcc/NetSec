import { Alert, Descriptions, Space, Timeline, Typography } from "antd";

import { Badge } from "../../components/ui";
import {
  cleanText,
  eventTypeLabel,
  formatTime,
  phaseLabel,
  roleLabel,
  statusLabel,
  toolName,
  toolOutputSummary,
  toolStatus,
} from "../../components/agent-conversation-utils";
import type {
  AgentEvent,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeTask,
  AgentToolLoopHistoryResponse,
} from "../../types";
import { compact, runtimeTaskTone } from "../../ui-format";
import type { Localizer } from "./cockpitTypes";
import { getSessionDisplayStatus, hasLiveTaskExecution } from "./session-control-capabilities";

const VISIBLE_ACTIVITY_EVENTS = new Set([
  "agent_runtime.task_created",
  "agent_runtime.task_updated",
  "agent_runtime.task_leased",
  "agent_runtime.task_released",
  "agent_runtime.worker_context_planned",
  "agent_runtime.production_service_handler_started",
  "agent_runtime.production_service_handler_completed",
  "agent_runtime.worker_reported",
  "agent_runtime.tool_loop_turn_recorded",
  "agent_runtime.observation_feedback_recorded",
  "agent_runtime.session_paused",
  "agent_runtime.session_continued",
  "agent_runtime.session_forked",
  "knowledge.search.completed",
  "skill.recommendation.completed",
  "assets.ingested",
  "web_surface.assessed",
  "targets.selected",
  "report.generated",
]);

export function AgentExecutionActivity({
  L,
  task,
  session,
  cockpit,
  toolLoop,
  events,
  waitingForUser,
}: {
  L: Localizer;
  task: AgentRuntimeTask | null;
  session: AgentRuntimeSession | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  events: AgentEvent[];
  waitingForUser: boolean;
}) {
  if (!task && !session) return null;

  const hasActiveLease = Boolean(cockpit?.focus_task?.has_active_lease || task?.lease?.status === "active");
  const executing = hasLiveTaskExecution(task, hasActiveLease);
  const displayStatus = getSessionDisplayStatus({
    session,
    task,
    waitingForUser,
    cockpitHasActiveLease: hasActiveLease,
  });
  const failed = ["failed", "cancelled", "canceled"].includes(displayStatus);
  const completed = ["completed", "succeeded"].includes(displayStatus);
  const paused = displayStatus === "paused";
  const phase = phaseLabel(task?.phase || task?.worker_kind || "", L);
  const latestTurn = cockpit?.latest_tool_loop || toolLoop?.latest_turn || toolLoop?.turns?.at(-1) || null;
  const latestToolCall = latestTurn?.tool_calls?.at(-1) || null;
  const recentEvents = events
    .filter((event) => VISIBLE_ACTIVITY_EVENTS.has(event.event_type))
    .slice(-5);

  const headline = waitingForUser
    ? L("cockpit.activity.waitingUser")
    : executing
      ? L("cockpit.activity.executing", { phase })
      : failed
        ? L("cockpit.activity.failed")
        : completed
          ? L("cockpit.activity.completed")
          : paused
            ? L("cockpit.activity.paused")
            : L("cockpit.activity.waitingWorker");
  const description = waitingForUser
    ? L("cockpit.activity.waitingUserDetail")
    : executing
      ? L("cockpit.activity.executingDetail")
      : failed
        ? cleanText(task?.blockers?.[0] || task?.next_action) || L("cockpit.activity.failedDetail")
        : completed
          ? L("cockpit.activity.completedDetail")
          : paused
            ? L("cockpit.activity.pausedDetail")
            : L("cockpit.activity.waitingWorkerDetail");
  const alertType = failed ? "error" : waitingForUser || paused ? "warning" : completed ? "success" : "info";

  const detailItems = [
    {
      key: "status",
      label: L("cockpit.activity.status"),
      children: <Badge tone={runtimeTaskTone(displayStatus)}>{statusLabel(displayStatus, L)}</Badge>,
    },
    {
      key: "worker",
      label: L("cockpit.activity.worker"),
      children: roleLabel(task?.agent_role || session?.agent_role || "supervisor", L),
    },
    {
      key: "tool",
      label: L("cockpit.activity.currentTool"),
      children: latestToolCall
        ? `${toolName(latestToolCall)} · ${statusLabel(toolStatus(latestToolCall), L)}`
        : L("cockpit.activity.noTool"),
    },
    {
      key: "heartbeat",
      label: L("cockpit.activity.lastHeartbeat"),
      children: task?.lease?.heartbeat_at
        ? formatTime(task.lease.heartbeat_at)
        : L("cockpit.activity.noLease"),
    },
    {
      key: "next",
      label: L("cockpit.activity.nextAction"),
      children: compact(cleanText(cockpit?.next_action || task?.next_action) || L("generated.waitingForTheAgentToProposeTheNextStep"), 120),
      span: 2,
    },
  ];

  const timelineItems = recentEvents.length
    ? recentEvents.map((event) => ({
        key: event.event_id,
        color: activityColor(event),
        children: (
          <div>
            <Space size={8} wrap>
              <Typography.Text strong>{eventTypeLabel(event.event_type, L)}</Typography.Text>
              <Typography.Text type="secondary">{formatTime(event.created_at)}</Typography.Text>
            </Space>
            <div>
              <Typography.Text type="secondary">
                {compact(activitySummary(event, L), 180)}
              </Typography.Text>
            </div>
          </div>
        ),
      }))
    : [
        {
          key: "waiting-for-activity",
          color: "gray",
          children: <Typography.Text type="secondary">{L("cockpit.activity.noEvents")}</Typography.Text>,
        },
      ];

  return (
    <section aria-live="polite" aria-label={L("cockpit.activity.title")}>
      <Alert
        showIcon
        type={alertType}
        message={headline}
        description={
          <Space direction="vertical" size={12} style={{ width: "100%" }}>
            <Typography.Text type="secondary">{description}</Typography.Text>
            <Descriptions size="small" column={{ xs: 1, sm: 2 }} items={detailItems} />
            {latestToolCall && toolOutputSummary(latestToolCall) ? (
              <Typography.Paragraph type="secondary" ellipsis={{ rows: 2 }}>
                {toolOutputSummary(latestToolCall)}
              </Typography.Paragraph>
            ) : null}
            <div>
              <Typography.Text strong>{L("cockpit.activity.recentEvents")}</Typography.Text>
              <Timeline style={{ marginTop: 12 }} items={timelineItems} />
            </div>
          </Space>
        }
      />
    </section>
  );
}

function activityColor(event: AgentEvent): string {
  const status = String(event.payload?.status || "").toLowerCase();
  if (status.includes("fail") || status.includes("error") || event.event_type.endsWith("execution_failed")) return "red";
  if (status.includes("wait") || status.includes("pause") || status.includes("block")) return "orange";
  if (status.includes("complete") || status.includes("success") || event.event_type.endsWith("_completed")) return "green";
  return "blue";
}

function activitySummary(event: AgentEvent, L: Localizer): string {
  const payload = event.payload || {};
  if (event.event_type === "agent_runtime.tool_loop_turn_recorded") {
    const calls = Array.isArray(payload.tool_calls)
      ? payload.tool_calls.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
      : [];
    const tools = calls.slice(-3).map(toolName).filter(Boolean);
    const summary = cleanText(String(payload.summary || payload.chosen_action || ""));
    return [tools.length ? `${L("generated.tool")}: ${tools.join(", ")}` : "", summary].filter(Boolean).join(" · ");
  }
  const summary = cleanText(String(
    payload.summary ||
    payload.message ||
    payload.objective ||
    payload.title ||
    payload.next_action ||
    payload.status ||
    payload.worker_kind ||
    "",
  ));
  return summary || eventTypeLabel(event.event_type, L);
}

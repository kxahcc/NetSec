import { useEffect, useRef, useState } from "react";
import { Alert, Descriptions, Space, Timeline, Typography } from "antd";

import { api } from "../../api";
import { Badge } from "../../components/ui";
import {
  cleanText,
  eventTypeLabel,
  formatTime,
  nextActionLabel,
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
import { formatDuration, formatTokenCount, nodeDisplayName, sanitizeMainCopy, toolDisplayName } from "../../components/agent-conversation-parts";
import type { Localizer } from "./cockpitTypes";
import { getSessionDisplayStatus, hasLiveTaskExecution } from "./session-control-capabilities";
import { VISIBLE_ACTIVITY_EVENT_SET } from "../../product/activity-event-types";

export function AgentExecutionActivity({
  L,
  task,
  session,
  cockpit,
  toolLoop,
  events,
  waitingForUser,
  missionStatus,
  liveModelStream,
}: {
  L: Localizer;
  task: AgentRuntimeTask | null;
  session: AgentRuntimeSession | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  events: AgentEvent[];
  waitingForUser: boolean;
  missionStatus?: string;
  liveModelStream: { active: boolean; text: string };
}) {
  if (!task && !session) return null;

  const hasActiveLease = Boolean(cockpit?.focus_task?.has_active_lease || task?.lease?.status === "active");
  const executing = hasLiveTaskExecution(task, hasActiveLease);
  let displayStatus = getSessionDisplayStatus({
    session,
    task,
    waitingForUser,
    cockpitHasActiveLease: hasActiveLease,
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
  if (
    ["ready", "planned", "queued", "not_started"].includes(displayStatus) &&
    hasTerminalProjection &&
    !executing &&
    !waitingForUser
  ) {
    displayStatus = "completed";
  }
  const failed = ["failed", "cancelled", "canceled"].includes(displayStatus);
  const completed = ["completed", "succeeded"].includes(displayStatus);
  const paused = displayStatus === "paused";
  const phase = phaseLabel(cockpit?.host_phase || task?.phase || task?.worker_kind || "", L);
  const latestTurn = cockpit?.latest_tool_loop || toolLoop?.latest_turn || toolLoop?.turns?.at(-1) || null;
  const latestToolCall = latestTurn?.tool_calls?.at(-1) || null;
  // The activity timeline is operator-facing: drop bookkeeping events that carry
  // no state change, and collapse repeats so the list stays readable.
  const recentEvents = (() => {
    const noise = new Set([
      "agent_runtime.task_updated",
      "agent_runtime.task_heartbeat",
      "agent_runtime.memory_snapshot_recorded",
      "agent_runtime.task_execution_envelope_loaded",
      "agent_runtime.worker_reported",
    ]);
    const seen = new Set<string>();
    const out: AgentEvent[] = [];
    for (const event of events.slice(-120)) {
      if (!VISIBLE_ACTIVITY_EVENT_SET.has(event.event_type)) continue;
      if (noise.has(event.event_type)) continue;
      const signature = `${event.event_type}|${activitySummary(event, L)}`;
      if (seen.has(signature)) continue;
      seen.add(signature);
      out.push(event);
    }
    return out.slice(-14);
  })();
  const latestModelEvent = [...events]
    .reverse()
    .find((event) => event.event_type.startsWith("agent_runtime.model_call_"));
  const latestToolEvent = [...events]
    .reverse()
    .find((event) => event.event_type.startsWith("agent_runtime.tool_call_"));
  const latestGraphEvent = [...events]
    .reverse()
    .find((event) => event.event_type === "agent_framework.graph_run");
  const hostModelUsage =
    task?.metadata?.host_target_model_usage &&
    typeof task.metadata.host_target_model_usage === "object"
      ? (task.metadata.host_target_model_usage as Record<string, unknown>)
      : null;
  const recordedModelCalls = Number(
    hostModelUsage?.calls ||
    cockpit?.target_session?.budget?.model_calls ||
    0,
  );
  const recordedToolCalls = Number(
    cockpit?.target_session?.budget?.tool_calls ||
    0,
  );
  const lastWorkerSummary = String(task?.metadata?.last_worker_report_summary || "");
  const lastWorkerAt = String(task?.metadata?.last_worker_report_at || "");
  // The board answers "is a task claimed"; the operator is asking "is anything working".
  // A stage whose work runs inside the graph (the obligation roles, the Host lane's run
  // agent) has no claimed task while it works, so a run proving obligations every 30 seconds
  // read as "queued, no agent is running" (measured on the live console, 2026-09-21).
  const lastWorkEvent = [latestModelEvent, latestToolEvent, latestGraphEvent]
    .filter((event): event is AgentEvent => Boolean(event))
    .sort((left, right) => new Date(right.created_at).getTime() - new Date(left.created_at).getTime())[0];
  const workingRecently =
    Boolean(lastWorkEvent) && Date.now() - new Date(lastWorkEvent!.created_at).getTime() <= 300_000;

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
            : workingRecently
              ? L("cockpit.activity.executing", { phase })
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
            : workingRecently
              ? L("cockpit.activity.executingDetail")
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
      key: "model",
      label: L("cockpit.activity.currentModelCall"),
      children: latestModelEvent
        ? modelCallSummary(latestModelEvent, L)
        : recordedModelCalls > 0
          ? `${recordedModelCalls} ${L("ui.modelCalls")}`
          : L("cockpit.activity.noModelCall"),
    },
    {
      key: "tool",
      label: L("cockpit.activity.currentTool"),
      children: latestToolEvent
        ? toolCallSummary(latestToolEvent, L)
        : latestToolCall
          ? `${toolName(latestToolCall)} · ${statusLabel(toolStatus(latestToolCall), L)}`
          : recordedToolCalls > 0
            ? `${recordedToolCalls} ${L("ui.toolCalls")}`
          : L("cockpit.activity.noTool"),
    },
    {
      key: "heartbeat",
      label: L("cockpit.activity.lastHeartbeat"),
      children: task?.lease?.heartbeat_at
        ? formatTime(task.lease.heartbeat_at)
        : completed || failed
          ? statusLabel(displayStatus, L)
          : L("cockpit.activity.noLease"),
    },
    {
      key: "next",
      label: L("cockpit.activity.nextAction"),
      children: compact(
        waitingForUser
          ? L("cockpit.activity.waitingUserDetail")
          : failed
            ? task?.host_run_id
              ? nextActionLabel(`inspect_host_run_recovery:${task.host_run_id}`, L)
              : L("cockpit.activity.failedDetail")
            : completed
            ? L("generated.runFinishedNothingToDo")
            : paused
              ? L("cockpit.activity.pausedDetail")
              : cockpit?.next_action || task?.next_action
                ? nextActionLabel(String(cockpit?.next_action || task?.next_action), L)
                : L("generated.waitingForTheAgentToProposeTheNextStep"),
        120,
      ),
    },
  ];

  const timelineItems = recentEvents.length
    ? recentEvents.map((event) => ({
        key: event.event_id,
        color: activityColor(event),
        content: (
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
    : lastWorkerSummary && (completed || failed)
      ? [
          {
            key: "last-worker-report",
            color: completed ? "green" : "red",
            content: (
              <div>
                <Space size={8} wrap>
                  <Typography.Text strong>{L("cockpit.activity.event.workerReported")}</Typography.Text>
                  {lastWorkerAt ? (
                    <Typography.Text type="secondary">{formatTime(lastWorkerAt)}</Typography.Text>
                  ) : null}
                </Space>
                <div>
                  <Typography.Text type="secondary">
                    {compact(lastWorkerSummary, 220)}
                  </Typography.Text>
                </div>
              </div>
            ),
          },
        ]
      : [
        {
          key: "waiting-for-activity",
          color: "gray",
          content: (
            <Typography.Text type="secondary">
              {completed
                ? L("cockpit.activity.noRecentFinished")
                : failed
                  ? L("cockpit.activity.noRecentFailed")
                  : L("cockpit.activity.noEvents")}
            </Typography.Text>
          ),
        },
      ];

  return (
    <section aria-live="polite" aria-label={L("cockpit.activity.title")}>
      <Alert
        showIcon
        type={alertType}
        title={headline}
        description={
          <Space orientation="vertical" size={12} style={{ width: "100%" }}>
            <Typography.Text type="secondary">{description}</Typography.Text>
            <Descriptions size="small" column={{ xs: 1, sm: 2 }} items={detailItems} />
            {liveModelStream.active ? (
              <div>
                <Typography.Text strong>{L("cockpit.activity.liveModelOutput")}</Typography.Text>
                <pre
                  style={{
                    marginTop: 8,
                    marginBottom: 0,
                    maxHeight: 180,
                    overflow: "auto",
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-word",
                    background: "#fafafa",
                    padding: 8,
                    borderRadius: 6,
                    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
                    fontSize: 12,
                  }}
                >
                  {liveModelStream.text || L("cockpit.activity.waitingModelStream")}
                </pre>
              </div>
            ) : null}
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

export function useLiveModelStream(
  task: AgentRuntimeTask | null,
  events: AgentEvent[],
): { active: boolean; text: string } {
  const [text, setText] = useState("");
  const [active, setActive] = useState(false);
  const cursorRef = useRef(0);
  const textRef = useRef("");
  const executionRef = useRef("");
  const pollIntervalMs = 700;

  const modelEvents = events.filter((event) => event.event_type.startsWith("agent_runtime.model_call_"));
  const lastModelEvent = modelEvents[modelEvents.length - 1] || null;
  const streaming = Boolean(
    lastModelEvent &&
      ["agent_runtime.model_call_started", "agent_runtime.model_call_queued"].includes(lastModelEvent.event_type),
  );
  const executionId = String(lastModelEvent?.payload?.execution_id || "");

  useEffect(() => {
    if (!task || !streaming) {
      cursorRef.current = 0;
      textRef.current = "";
      setText("");
      setActive(false);
      return;
    }
    if (executionRef.current !== executionId) {
      executionRef.current = executionId;
      cursorRef.current = 0;
      textRef.current = "";
      setText("");
    }
    setActive(true);
    let cancelled = false;
    let finished = false;
    let handle = 0;
    const tick = async () => {
      if (cancelled) return;
      if (window.document.hidden) return;
      try {
        const tail = await api.modelStreamTail(task.engagement_id, task.task_id, executionId, cursorRef.current);
        if (cancelled) return;
        if (tail.done) {
          finished = true;
          setActive(false);
          if (handle) window.clearInterval(handle);
          return;
        }
        if (tail.seq > cursorRef.current) {
          cursorRef.current = tail.seq;
          if (tail.text) {
            textRef.current += tail.text;
            setText(textRef.current);
          }
        }
      } catch {
        // Transient stream fetch failures must not disturb the cockpit.
      }
    };
    handle = window.setInterval(() => {
      if (!finished) void tick();
    }, pollIntervalMs);
    void tick();
    return () => {
      cancelled = true;
      window.clearInterval(handle);
    };
  }, [task?.task_id, streaming, executionId, lastModelEvent?.event_id]);

  return { active, text };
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
  if (event.event_type === "agent_runtime.host_stage_node_executed") {
    return [nodeDisplayName(cleanText(String(payload.node_id || "")), L), cleanText(String(payload.summary || ""))]
      .filter(Boolean)
      .join(" · ");
  }
  if (event.event_type.startsWith("agent_runtime.model_call_")) {
    return modelCallSummary(event, L);
  }
  if (event.event_type.startsWith("agent_runtime.tool_call_")) {
    return toolCallSummary(event, L);
  }
  if (event.event_type === "agent_runtime.tool_loop_turn_recorded") {
    const calls = Array.isArray(payload.tool_calls)
      ? payload.tool_calls.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
      : [];
    const tools = calls.slice(-3).map(toolName).filter(Boolean);
    const summary = cleanText(String(payload.summary || payload.chosen_action || ""));
    return [tools.length ? `${L("generated.tool")}: ${tools.join(", ")}` : "", summary].filter(Boolean).join(" · ");
  }
  if (event.event_type.startsWith("agent_runtime.context_assembly_")) {
    const duration = Number(payload.duration_ms || 0);
    const warningCount = Number(payload.warning_count || 0);
    return [
      contextAssemblySummary(event.event_type, cleanText(String(payload.error_message || "")), L),
      duration > 0 ? `${duration} ms` : "",
      warningCount > 0 ? L("cockpit.activity.contextWarnings", { count: warningCount }) : "",
    ].filter(Boolean).join(" · ");
  }
  if (payload.next_action) {
    return nextActionLabel(String(payload.next_action), L);
  }
  const summary = sanitizeMainCopy(cleanText(String(
    payload.summary ||
    payload.message ||
    payload.objective ||
    payload.title ||
    payload.next_action ||
    payload.status ||
    payload.worker_kind ||
    "",
  )));
  return summary || eventTypeLabel(event.event_type, L);
}

function contextAssemblySummary(eventType: string, error: string, L: Localizer): string {
  if (eventType.endsWith("_started")) return L("cockpit.activity.contextStarting");
  if (eventType.endsWith("_completed")) return L("cockpit.activity.contextReady");
  if (error) return `${L("cockpit.activity.contextFailedDetail")} ${error}`;
  return L("cockpit.activity.contextFailedDetail");
}

function modelCallSummary(event: AgentEvent, L: Localizer): string {
  const payload = event.payload || {};
  const provider = cleanText(String(payload.provider || ""));
  const model = cleanText(String(payload.model || ""));
  const duration = Number(payload.duration_ms || 0);
  const cache = cleanText(String(payload.cache_status || "unknown"));
  const error = cleanText(String(payload.error_message || ""));
  const summary = cleanText(String(payload.summary || ""));
  const usage = payload.usage && typeof payload.usage === "object" ? payload.usage as Record<string, unknown> : {};
  const total = Number(usage.total_tokens || 0);
  const hit = Number(usage.prompt_cache_hit_tokens || usage.cached_prompt_tokens || 0);
  const hitRatio = total > 0 ? Math.round((hit / total) * 100) : 0;
  const route = [provider, model].filter(Boolean).join(" / ");
  const metrics = [
    duration > 0 ? `${duration} ms` : "",
    total > 0 ? `${L("generated.analyticsTokens")} ${formatTokenCount(total)}` : "",
    cache && cache !== "unknown" ? `${L("cockpit.activity.cache")} ${cache === "hit" ? L("conv.cache.hit") : cache === "miss" ? L("conv.cache.miss") : cache}` : "",
    hitRatio > 0 ? `${L("conv.cache.hitRate")} ${hitRatio}%` : "",
  ].filter(Boolean).join(" · ");
  return [route, summary || error, metrics].filter(Boolean).join(" · ") || eventTypeLabel(event.event_type, L);
}

/**
 * A tool's own output is often a JSON document, and printed raw it reads as noise in the
 * status line.  Measured on a real run, the latest tool summary began
 * `{ "type": "skill_search_result", "results": [ { "kind": "agent_skill_catalog_entry_v2"`,
 * which is the "garbled latest tool" an operator reported.  Known shapes become one
 * sentence; an unknown one shows its most readable field, never the whole document.
 */
function humanToolSummary(text: string, L: Localizer): string {
  const raw = String(text || "").trim();
  if (!raw.startsWith("{") && !raw.startsWith("[")) return raw;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) return L("generated.toolSummaryItems", { count: parsed.length });
    const body = parsed as Record<string, unknown>;
    if (Array.isArray(body.results)) {
      return L("generated.toolSummaryItems", { count: (body.results as unknown[]).length });
    }
    for (const key of ["message", "summary", "detail", "error", "reason", "status"]) {
      const value = body[key];
      if (typeof value === "string" && value.trim()) return compact(value.trim(), 120);
    }
    return L("generated.toolSummaryStructured");
  } catch {
    return compact(raw, 120);
  }
}

function toolCallSummary(event: AgentEvent, L: Localizer): string {
  const payload = event.payload || {};
  const metadata = payload.metadata && typeof payload.metadata === "object"
    ? payload.metadata as Record<string, unknown>
    : {};
  const tool = cleanText(String(payload.tool_id || L("generated.tool")));
  const summary = humanToolSummary(
    sanitizeMainCopy(cleanText(String(payload.summary || payload.error_message || ""))),
    L,
  );
  const duration = Number(payload.duration_ms || 0);
  const lifecycleStatus = event.event_type.replace("agent_runtime.tool_call_", "");
  const command = sanitizeMainCopy(commandText(metadata.command) || commandText(metadata.requested_command));
  // Commands can be multi-hundred-character shell scripts: keep only a short
  // recognisable head and never dump the whole script into the headline card.
  const commandHead = command && command.length <= 96 ? command : command ? `${compact(command, 72)}…` : "";
  const returncode = metadata.returncode === undefined || metadata.returncode === null
    ? ""
    : `exit ${String(metadata.returncode)}`;
  return [
    toolDisplayName(tool, L),
    statusLabel(lifecycleStatus, L),
    commandHead,
    returncode,
    compact(summary, 120),
    duration > 0 ? `${formatDuration(duration)}` : "",
  ].filter(Boolean).join(" · ");
}

function commandText(value: unknown): string {
  if (Array.isArray(value)) return value.map(String).join(" ");
  return typeof value === "string" ? value : "";
}

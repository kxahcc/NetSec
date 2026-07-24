import { Badge, Empty, Panel } from "./ui";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import type { AgentEvent, ReportResponse } from "../types";

type EventFeedTransport = "websocket" | "sse" | "poll";
type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export function ReportPanel({
  report,
  responseLanguage,
}: {
  report: ReportResponse | null;
  responseLanguage: string;
}) {
  const { t } = useI18n();
  return (
    <Panel title={t("report.title")} eyebrow={t("report.eyebrow")} span="span-8">
      {report ? (
        <>
          <div className="summary-strip">
            <span>{report.report_id}</span>
            <span>
              {t("report.source")} {compact(report.source_sha256, 16)}
            </span>
            <span>
              {t("report.markdown")} {compact(report.markdown_sha256, 16)}
            </span>
            <span>
              {t("agent.responseLanguage")}: {report.response_language || responseLanguage}
            </span>
          </div>
          <pre className="report-view">{report.markdown}</pre>
        </>
      ) : (
        <Empty>{t("report.empty")}</Empty>
      )}
    </Panel>
  );
}

export function AuditEventsPanel({
  events,
  eventFeedStatus,
  liveEventsEnabled,
  setLiveEventsEnabled,
  eventFeedTransport,
  setEventFeedTransport,
  eventStreamConnected,
  eventCursor,
  currentEngagementId,
  runAction,
  pollEngagementEvents,
}: {
  events: AgentEvent[];
  eventFeedStatus: {
    totalEventCount: number;
    lastNewEventCount: number;
    hasMore: boolean;
    cursorFound: boolean;
    lastPollAt: string | number | null;
    error: string;
  };
  liveEventsEnabled: boolean;
  setLiveEventsEnabled: (value: boolean) => void;
  eventFeedTransport: EventFeedTransport;
  setEventFeedTransport: (value: EventFeedTransport) => void;
  eventStreamConnected: boolean;
  eventCursor: string;
  currentEngagementId: string;
  runAction: RunAction;
  pollEngagementEvents: () => Promise<unknown> | unknown;
}) {
  const { t } = useI18n();
  const transportLabel =
    eventFeedTransport === "websocket"
      ? eventStreamConnected
        ? "ws connected"
        : "websocket"
      : eventFeedTransport === "sse"
        ? eventStreamConnected
          ? "sse connected"
          : "sse"
        : "poll";
  const transportTone =
    eventFeedTransport !== "poll" && eventStreamConnected
      ? "ok"
      : eventFeedTransport !== "poll"
        ? "warn"
        : "neutral";

  return (
    <Panel title={t("audit.title")} eyebrow={t("audit.eyebrow")} span="span-4">
      <div className="summary-strip">
        <span>{t("audit.shown", { shown: events.length, total: eventFeedStatus.totalEventCount || events.length })}</span>
        <span>{t("audit.new", { count: eventFeedStatus.lastNewEventCount })}</span>
        <Badge tone={liveEventsEnabled && !eventFeedStatus.error ? "ok" : eventFeedStatus.error ? "danger" : "neutral"}>
          {liveEventsEnabled ? t("audit.live") : t("audit.paused")}
        </Badge>
        <Badge tone={transportTone}>{transportLabel}</Badge>
        {eventFeedStatus.hasMore ? <Badge tone="warn">{t("audit.more")}</Badge> : null}
        {!eventFeedStatus.cursorFound ? <Badge tone="warn">{t("audit.cursorReset")}</Badge> : null}
      </div>
      <div className="button-row">
        <label className="checkbox-line">
          <input type="checkbox" checked={liveEventsEnabled} onChange={(event) => setLiveEventsEnabled(event.target.checked)} />
          {t("audit.liveEvents")}
        </label>
        <select
          value={eventFeedTransport}
          onChange={(event) => setEventFeedTransport(event.target.value as EventFeedTransport)}
          aria-label="Event feed transport"
        >
          <option value="websocket">WebSocket stream</option>
          <option value="sse">SSE stream</option>
          <option value="poll">Poll fallback</option>
        </select>
        <button onClick={() => runAction(() => pollEngagementEvents(), t("error.eventPoll"))} disabled={!currentEngagementId}>
          {t("audit.pollNow")}
        </button>
      </div>
      <p className="muted">
        Cursor {compact(eventCursor, 24) || "-"}
        {eventFeedStatus.lastPollAt ? ` · ${t("audit.lastUpdate")} ${new Date(eventFeedStatus.lastPollAt).toLocaleTimeString()}` : ""}
        {eventFeedStatus.error ? ` · ${eventFeedStatus.error}` : ""}
      </p>
      <ol className="event-list">
        {events
          .slice(-12)
          .reverse()
          .map((event) => (
            <li key={event.event_id}>
              <strong>{event.event_type}</strong>
              <span>{event.actor}</span>
              <code>{event.event_id}</code>
            </li>
          ))}
      </ol>
      {!events.length && <Empty>{t("audit.noEvents")}</Empty>}
    </Panel>
  );
}

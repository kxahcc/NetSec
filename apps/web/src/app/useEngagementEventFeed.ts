import { useEffect, useRef, useState, type SetStateAction } from "react";

import { api } from "../api";
import type { AgentEvent, EventListResponse } from "../types";
import { mergeEvents, numberValue, objectValue, parseStreamJson } from "../app-support";

type EventFeedStatus = {
  lastPollAt: string;
  lastNewEventCount: number;
  totalEventCount: number;
  hasMore: boolean;
  cursorFound: boolean;
  error: string;
};

type EventFeedTransport = "poll" | "sse" | "websocket";

type UseEngagementEventFeedDeps = {
  engagementId: string;
  enabled: boolean;
  transport: EventFeedTransport;
  eventCursor: string;
  setEventCursor: (value: string) => void;
  setEvents: (value: SetStateAction<AgentEvent[]>) => void;
  setEventFeedStatus: (value: SetStateAction<EventFeedStatus>) => void;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<unknown>;
};

export function useEngagementEventFeed({
  engagementId,
  enabled,
  transport,
  eventCursor,
  setEventCursor,
  setEvents,
  setEventFeedStatus,
  refreshEngagement,
}: UseEngagementEventFeedDeps) {
  const eventCursorRef = useRef("");
  const silentRefreshTimerRef = useRef<number | null>(null);
  const [eventStreamConnected, setEventStreamConnected] = useState(false);
  const [eventStreamReconnectTick, setEventStreamReconnectTick] = useState(0);

  function resetEventFeedCursor() {
    eventCursorRef.current = "";
    setEventCursor("");
    setEventStreamConnected(false);
  }

  useEffect(() => {
    eventCursorRef.current = eventCursor || "";
  }, [eventCursor]);

  async function pollEngagementEvents(targetEngagementId = engagementId, cursor = eventCursor) {
    if (!targetEngagementId) {
      return;
    }
    const payload = (await api.events(targetEngagementId, { afterEventId: cursor || null, limit: 200 })) as EventListResponse;
    setEventFeedStatus({
      lastPollAt: new Date().toISOString(),
      lastNewEventCount: payload.event_count,
      totalEventCount: payload.total_event_count,
      hasMore: payload.has_more,
      cursorFound: payload.cursor_found,
      error: "",
    });
    if (payload.next_cursor) {
      eventCursorRef.current = payload.next_cursor;
      setEventCursor(payload.next_cursor);
    }
    if (!payload.events.length) {
      return;
    }
    setEvents((current) => mergeEvents(current, payload.events));
    await refreshEngagement(targetEngagementId, { silent: true, includeEvents: false });
  }

  function scheduleSilentEngagementRefresh(targetEngagementId = engagementId) {
    if (!targetEngagementId || typeof window === "undefined") {
      return;
    }
    if (silentRefreshTimerRef.current !== null) {
      return;
    }
    silentRefreshTimerRef.current = window.setTimeout(() => {
      silentRefreshTimerRef.current = null;
      void refreshEngagement(targetEngagementId, { silent: true, includeEvents: false });
    }, 350);
  }

  useEffect(() => {
    return () => {
      if (silentRefreshTimerRef.current !== null) {
        window.clearTimeout(silentRefreshTimerRef.current);
        silentRefreshTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!engagementId || !enabled || transport !== "poll") {
      return;
    }
    let cancelled = false;
    let inFlight = false;
    const poll = async () => {
      if (cancelled || inFlight) {
        return;
      }
      inFlight = true;
      try {
        await pollEngagementEvents(engagementId, eventCursor);
      } catch (error) {
        if (!cancelled) {
          setEventFeedStatus((current) => ({
            ...current,
            lastPollAt: new Date().toISOString(),
            error: error instanceof Error ? error.message : String(error),
          }));
        }
      } finally {
        inFlight = false;
      }
    };
    const handle = window.setInterval(() => {
      void poll();
    }, 4000);
    return () => {
      cancelled = true;
      window.clearInterval(handle);
    };
  }, [engagementId, eventCursor, enabled, transport]);

  useEffect(() => {
    if (!engagementId || !enabled || transport !== "websocket") {
      setEventStreamConnected(false);
      return;
    }
    if (typeof window === "undefined" || typeof window.WebSocket === "undefined") {
      setEventFeedStatus((current) => ({
        ...current,
        error: "WebSocket is not available; switch to SSE or poll transport.",
      }));
      return;
    }
    let closed = false;
    let reconnectTimer: number | null = null;
    const scheduleReconnect = (reason: string) => {
      if (closed) {
        return;
      }
      setEventStreamConnected(false);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: reason,
      }));
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      reconnectTimer = window.setTimeout(() => {
        if (!closed && enabled && transport === "websocket") {
          setEventStreamReconnectTick((current) => current + 1);
        }
      }, 1500);
    };
    const socket = new window.WebSocket(
      api.eventsWebSocketUrl(engagementId, {
        afterEventId: eventCursorRef.current || null,
        maxEvents: 1000,
        idleTimeoutSeconds: 120,
        pollIntervalSeconds: 1,
      }),
    );
    socket.onopen = () => {
      if (closed) {
        return;
      }
      setEventStreamConnected(true);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: "",
      }));
    };
    socket.onmessage = (message) => {
      const data = parseStreamJson(message.data);
      if (!data) {
        scheduleReconnect("WebSocket stream returned malformed JSON; reconnecting from the last event cursor.");
        return;
      }
      const type = String(data?.type || "");
      if (type === "agent_event") {
        const event = objectValue(data?.event) as unknown as AgentEvent | null;
        const cursor = String(data?.cursor || event?.event_id || "");
        if (!event?.event_id) {
          return;
        }
        eventCursorRef.current = cursor || event.event_id;
        setEventCursor(eventCursorRef.current);
        setEvents((current) => mergeEvents(current, [event]));
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          lastNewEventCount: 1,
          totalEventCount: current.totalEventCount + 1,
          hasMore: Boolean(data?.has_more),
          cursorFound: true,
          error: "",
        }));
        scheduleSilentEngagementRefresh(engagementId);
        return;
      }
      if (type === "cursor_reset") {
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          lastNewEventCount: numberValue(data?.recovered_event_count, 0),
          totalEventCount: numberValue(data?.total_event_count, current.totalEventCount),
          hasMore: false,
          cursorFound: false,
          error: "",
        }));
        return;
      }
      if (type === "heartbeat" || type === "stream_opened") {
        const cursor = String(data?.cursor || eventCursorRef.current || "");
        if (cursor) {
          eventCursorRef.current = cursor;
          setEventCursor(cursor);
        }
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          totalEventCount: numberValue(data?.total_event_count, current.totalEventCount),
          error: "",
        }));
        return;
      }
      if (type === "stream_closed") {
        scheduleReconnect("WebSocket stream reached its idle/max-events boundary; reconnecting from the last cursor.");
        return;
      }
      if (type === "stream_error") {
        scheduleReconnect(String(data?.error || "WebSocket stream error; reconnecting."));
      }
    };
    socket.onerror = () => {
      if (!closed) {
        scheduleReconnect("WebSocket stream interrupted; reconnecting from the last event cursor.");
      }
    };
    socket.onclose = () => {
      if (!closed) {
        scheduleReconnect("WebSocket stream closed; reconnecting from the last event cursor.");
      }
    };
    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      socket.close();
      setEventStreamConnected(false);
    };
  }, [engagementId, enabled, eventStreamReconnectTick, transport]);

  useEffect(() => {
    if (!engagementId || !enabled || transport !== "sse") {
      setEventStreamConnected(false);
      return;
    }
    if (typeof window === "undefined" || typeof window.EventSource === "undefined") {
      setEventFeedStatus((current) => ({
        ...current,
        error: "EventSource is not available; switch to poll transport.",
      }));
      return;
    }
    let closed = false;
    const source = new window.EventSource(
      api.eventsStreamUrl(engagementId, {
        afterEventId: eventCursorRef.current || null,
        maxEvents: 1000,
        idleTimeoutSeconds: 120,
        pollIntervalSeconds: 1,
      }),
    );
    source.onopen = () => {
      if (closed) {
        return;
      }
      setEventStreamConnected(true);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: "",
      }));
    };
    source.addEventListener("agent_event", (message) => {
      const data = parseStreamJson(message.data);
      if (!data) {
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          error: "SSE agent_event payload was malformed; EventSource will continue from the last cursor.",
        }));
        return;
      }
      const event = objectValue(data?.event) as unknown as AgentEvent | null;
      const cursor = String(data?.cursor || event?.event_id || "");
      if (!event?.event_id) {
        return;
      }
      eventCursorRef.current = cursor || event.event_id;
      setEventCursor(eventCursorRef.current);
      setEvents((current) => mergeEvents(current, [event]));
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        lastNewEventCount: 1,
        totalEventCount: current.totalEventCount + 1,
        hasMore: Boolean(data?.has_more),
        cursorFound: true,
        error: "",
      }));
      scheduleSilentEngagementRefresh(engagementId);
    });
    source.addEventListener("cursor_reset", (message) => {
      const data = parseStreamJson(message.data);
      if (!data) {
        return;
      }
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        lastNewEventCount: numberValue(data?.recovered_event_count, 0),
        totalEventCount: numberValue(data?.total_event_count, current.totalEventCount),
        hasMore: false,
        cursorFound: false,
        error: "",
      }));
    });
    source.addEventListener("heartbeat", (message) => {
      const data = parseStreamJson(message.data);
      if (!data) {
        return;
      }
      const cursor = String(data?.cursor || eventCursorRef.current || "");
      if (cursor) {
        eventCursorRef.current = cursor;
        setEventCursor(cursor);
      }
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        totalEventCount: numberValue(data?.total_event_count, current.totalEventCount),
        error: "",
      }));
    });
    source.addEventListener("stream_closed", () => {
      if (!closed) {
        setEventStreamConnected(false);
      }
    });
    source.onerror = () => {
      if (closed) {
        return;
      }
      setEventStreamConnected(false);
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: "SSE stream interrupted; EventSource will retry or switch to poll.",
      }));
    };
    return () => {
      closed = true;
      source.close();
      setEventStreamConnected(false);
    };
  }, [engagementId, enabled, transport]);

  return {
    eventStreamConnected,
    pollEngagementEvents,
    resetEventFeedCursor,
    scheduleSilentEngagementRefresh,
  };
}

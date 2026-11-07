import { useEffect, useRef, useState, type SetStateAction } from "react";
import { useQueryClient } from "@tanstack/react-query";

import { api } from "../api";
import {
  refreshTargetsForAgentEvent,
  type EventRefreshTarget,
} from "../product/engagement-event-refresh";
import { netsecQueryKeys } from "../product/query-keys";
import { mergeConversationTimelineEvents } from "../product/conversation-timeline-cache";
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
  selectedMissionId: string;
  selectedConversationId: string;
  aggregateMissionEvents: boolean;
  productConversationIds: string[];
  setEventCursor: (value: string) => void;
  setEvents: (value: SetStateAction<AgentEvent[]>) => void;
  setEventFeedStatus: (value: SetStateAction<EventFeedStatus>) => void;
};

export function useEngagementEventFeed({
  engagementId,
  enabled,
  transport,
  eventCursor,
  selectedMissionId,
  selectedConversationId,
  aggregateMissionEvents,
  productConversationIds,
  setEventCursor,
  setEvents,
  setEventFeedStatus,
}: UseEngagementEventFeedDeps) {
  const queryClient = useQueryClient();
  const eventCursorRef = useRef("");
  const refreshTimerRef = useRef<number | null>(null);
  const refreshInFlightRef = useRef(false);
  const pendingRefreshTargetsRef = useRef(new Map<string, EventRefreshTarget>());
  const selectionRef = useRef({
    missionId: selectedMissionId,
    conversationId: selectedConversationId,
    aggregateMissionEvents,
    productConversationIds,
  });
  selectionRef.current = {
    missionId: selectedMissionId,
    conversationId: selectedConversationId,
    aggregateMissionEvents,
    productConversationIds,
  };
  const [eventStreamConnected, setEventStreamConnected] = useState(false);
  const [eventFeedHydrated, setEventFeedHydrated] = useState(Boolean(eventCursor));
  const [eventStreamReconnectTick, setEventStreamReconnectTick] = useState(0);
  const [eventFeedUnavailable, setEventFeedUnavailable] = useState(false);
  const hydratedEngagementRef = useRef("");

  function mergeEventsIntoQueryCache(
    targetEngagementId: string,
    events: AgentEvent[],
    payload: Partial<EventListResponse> = {},
  ) {
    if (!targetEngagementId || !events.length) {
      return;
    }
    queryClient.setQueryData<EventListResponse | null>(
      netsecQueryKeys.engagement.events(targetEngagementId),
      (current) => {
        const merged = mergeEvents(current?.events || [], events);
        return {
          engagement_id: targetEngagementId,
          events: merged,
          event_count: payload.event_count ?? events.length,
          total_event_count: payload.total_event_count ?? current?.total_event_count ?? merged.length,
          after_event_id: payload.after_event_id ?? current?.after_event_id ?? null,
          has_more: payload.has_more ?? current?.has_more ?? false,
          next_cursor: payload.next_cursor || current?.next_cursor || merged[merged.length - 1]?.event_id || "",
          cursor_found: payload.cursor_found ?? current?.cursor_found ?? true,
          truncated: payload.truncated ?? current?.truncated ?? false,
        };
      },
    );
  }

  function resetEventFeedCursor() {
    eventCursorRef.current = "";
    setEventCursor("");
    setEventFeedHydrated(false);
    setEventStreamConnected(false);
  }

  useEffect(() => {
    eventCursorRef.current = eventCursor || "";
    if (eventCursor) setEventFeedHydrated(true);
  }, [eventCursor]);

  useEffect(() => {
    setEventFeedUnavailable(false);
  }, [engagementId]);

  useEffect(() => {
    if (!engagementId || !enabled) {
      hydratedEngagementRef.current = "";
      setEventFeedHydrated(false);
      return;
    }
    if (hydratedEngagementRef.current === engagementId) return;
    if (eventFeedUnavailable) {
      setEventFeedHydrated(false);
      return;
    }

    // An engagement switch must always establish a fresh durable cursor
    // before opening SSE/WebSocket. Relying on a separate broad refresh here
    // created a race: the lifecycle reset could clear the cursor after the
    // initial fetch, leaving the conversation frozen while workers ran.
    let cancelled = false;
    hydratedEngagementRef.current = engagementId;
    eventCursorRef.current = "";
    setEventCursor("");
    setEventFeedHydrated(false);
    let unreadable = false;
    void pollEngagementEvents(engagementId, "", true)
      .catch((error) => {
        if (!cancelled) {
          const message = error instanceof Error ? error.message : String(error);
          const unavailable = /unknown engagement|not found|\b400\b|\b404\b/i.test(message);
          if (unavailable) {
            unreadable = true;
            setEventFeedUnavailable(true);
          }
          setEventFeedStatus((current) => ({
            ...current,
            lastPollAt: new Date().toISOString(),
            error: message,
          }));
        }
      })
      .finally(() => {
        if (!cancelled && !unreadable && hydratedEngagementRef.current === engagementId) {
          setEventFeedHydrated(true);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [enabled, engagementId, eventFeedUnavailable]);

  async function pollEngagementEvents(
    targetEngagementId = engagementId,
    cursor = eventCursor,
    latest = false,
  ) {
    if (!targetEngagementId) {
      return;
    }
    const payload = (await api.events(targetEngagementId, {
      afterEventId: cursor || null,
      limit: latest ? 1 : 100,
      latest,
    })) as EventListResponse;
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
    mergeEventsIntoQueryCache(targetEngagementId, payload.events, payload);
    if (cursor) scheduleEventRefresh(payload.events);
  }

  function scheduleEventRefresh(incomingEvents: AgentEvent[]) {
    if (typeof window === "undefined") return;
    const selected = selectionRef.current;
    const mergedTimelineEventIds = mergeConversationTimelineEvents(queryClient, {
      engagementId,
      missionId: selected.missionId,
      conversationId: selected.conversationId,
      aggregateMissionEvents: selected.aggregateMissionEvents,
      productConversationIds: selected.productConversationIds,
      events: incomingEvents,
    });
    const selectedTimelineKey = JSON.stringify(
      netsecQueryKeys.conversation.timeline(selected.conversationId),
    );
    for (const event of incomingEvents) {
      for (const target of refreshTargetsForAgentEvent(event, {
        missionId: selected.missionId,
        conversationId: selected.conversationId,
      })) {
        if (
          mergedTimelineEventIds.has(event.event_id) &&
          target.exact !== false &&
          JSON.stringify(target.queryKey) === selectedTimelineKey
        ) {
          continue;
        }
        const identity = `${target.exact === false ? "prefix" : "exact"}:${JSON.stringify(target.queryKey)}`;
        pendingRefreshTargetsRef.current.set(identity, target);
      }
    }
    if (!pendingRefreshTargetsRef.current.size || refreshTimerRef.current !== null || refreshInFlightRef.current) return;
    refreshTimerRef.current = window.setTimeout(() => {
      refreshTimerRef.current = null;
      void flushEventRefreshes();
    }, 500);
  }

  async function flushEventRefreshes() {
    if (refreshInFlightRef.current || !pendingRefreshTargetsRef.current.size) return;
    refreshInFlightRef.current = true;
    const targets = [...pendingRefreshTargetsRef.current.values()];
    pendingRefreshTargetsRef.current.clear();
    try {
      await Promise.all(
        targets.map((target) =>
          queryClient.invalidateQueries({
            queryKey: target.queryKey,
            exact: target.exact !== false,
            refetchType: "active",
          }),
        ),
      );
    } finally {
      refreshInFlightRef.current = false;
      if (pendingRefreshTargetsRef.current.size && refreshTimerRef.current === null) {
        refreshTimerRef.current = window.setTimeout(() => {
          refreshTimerRef.current = null;
          void flushEventRefreshes();
        }, 500);
      }
    }
  }

  useEffect(() => {
    return () => {
      if (refreshTimerRef.current !== null) {
        window.clearTimeout(refreshTimerRef.current);
        refreshTimerRef.current = null;
      }
      pendingRefreshTargetsRef.current.clear();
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
    }, 10000);
    return () => {
      cancelled = true;
      window.clearInterval(handle);
    };
  }, [engagementId, eventCursor, enabled, transport]);

  useEffect(() => {
    if (!engagementId || !enabled || eventFeedUnavailable || !eventFeedHydrated || transport !== "websocket") {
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
    let reconnectAttempts = 0;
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
      const delay = Math.min(30_000, 1_500 * 2 ** reconnectAttempts);
      reconnectAttempts += 1;
      if (reconnectAttempts >= 5) {
        closed = true;
        setEventFeedUnavailable(true);
        setEventFeedStatus((current) => ({
          ...current,
          error: "Live stream unavailable after repeated failures; use refresh or choose another engagement.",
        }));
        return;
      }
      reconnectTimer = window.setTimeout(() => {
        if (!closed && enabled && transport === "websocket") {
          setEventStreamReconnectTick((current) => current + 1);
        }
      }, delay);
    };
    const socket = new window.WebSocket(
      api.eventsWebSocketUrl(engagementId, {
        afterEventId: eventCursorRef.current || null,
        maxEvents: 100,
        idleTimeoutSeconds: 120,
        pollIntervalSeconds: 3,
      }),
    );
    socket.onopen = () => {
      if (closed) {
        return;
      }
      reconnectAttempts = 0;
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
        mergeEventsIntoQueryCache(engagementId, [event], {
          event_count: 1,
          total_event_count: numberValue(data?.total_event_count, 0),
          has_more: Boolean(data?.has_more),
          next_cursor: eventCursorRef.current,
          cursor_found: true,
        });
        setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          lastNewEventCount: 1,
          totalEventCount: current.totalEventCount + 1,
          hasMore: Boolean(data?.has_more),
          cursorFound: true,
          error: "",
        }));
        scheduleEventRefresh([event]);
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
  }, [engagementId, enabled, eventFeedHydrated, eventFeedUnavailable, eventStreamReconnectTick, transport]);

  useEffect(() => {
    if (!engagementId || !enabled || eventFeedUnavailable || !eventFeedHydrated || transport !== "sse") {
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
    let reconnectAttempts = 0;
    const source = new window.EventSource(
      api.eventsStreamUrl(engagementId, {
        afterEventId: eventCursorRef.current || null,
        maxEvents: 100,
        idleTimeoutSeconds: 120,
        pollIntervalSeconds: 3,
      }),
    );
    let reconnectTimer: number | null = null;
    const reconnectFromCurrentCursor = () => {
      if (closed) {
        return;
      }
      setEventStreamConnected(false);
      source.close();
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      const delay = Math.min(30_000, 1_500 * 2 ** reconnectAttempts);
      reconnectAttempts += 1;
      if (reconnectAttempts >= 5) {
        closed = true;
        setEventFeedUnavailable(true);
        setEventFeedStatus((current) => ({
          ...current,
          error: "Live stream unavailable after repeated failures; use refresh or choose another engagement.",
        }));
        return;
      }
      reconnectTimer = window.setTimeout(() => {
        if (!closed) {
          setEventStreamReconnectTick((current) => current + 1);
        }
      }, delay);
    };
    source.onopen = () => {
      if (closed) {
        return;
      }
      reconnectAttempts = 0;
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
      mergeEventsIntoQueryCache(engagementId, [event], {
        event_count: 1,
        total_event_count: numberValue(data?.total_event_count, 0),
        has_more: Boolean(data?.has_more),
        next_cursor: eventCursorRef.current,
        cursor_found: true,
      });
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        lastNewEventCount: 1,
        totalEventCount: current.totalEventCount + 1,
        hasMore: Boolean(data?.has_more),
        cursorFound: true,
        error: "",
      }));
      scheduleEventRefresh([event]);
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
      reconnectFromCurrentCursor();
    });
    source.onerror = () => {
      if (closed) {
        return;
      }
      setEventFeedStatus((current) => ({
        ...current,
        lastPollAt: new Date().toISOString(),
        error: "SSE stream interrupted; EventSource will retry or switch to poll.",
      }));
      reconnectFromCurrentCursor();
    };
    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      source.close();
      setEventStreamConnected(false);
    };
  }, [engagementId, enabled, eventFeedHydrated, eventFeedUnavailable, eventStreamReconnectTick, transport]);

  return {
    eventStreamConnected,
    pollEngagementEvents,
    resetEventFeedCursor,
  };
}

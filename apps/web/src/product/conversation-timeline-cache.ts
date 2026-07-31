import type { QueryClient } from "@tanstack/react-query";

import { mergeEvents } from "../app-support";
import type { AgentEvent, ConversationTimelineResponse } from "../types";
import { netsecQueryKeys } from "./query-keys";

/**
 * Project durable events received from a mutation or live stream directly
 * into the selected conversation. The server remains authoritative, but the
 * UI must not wait for another full Mission projection before showing work
 * that the control plane has already persisted.
 */
export function mergeConversationTimelineEvents(
  queryClient: QueryClient,
  {
    engagementId,
    missionId,
    conversationId,
    aggregateMissionEvents = false,
    productConversationIds = [],
    events,
  }: {
    engagementId: string;
    missionId?: string;
    conversationId: string;
    aggregateMissionEvents?: boolean;
    productConversationIds?: string[];
    events: AgentEvent[];
  },
): Set<string> {
  if (!engagementId || !conversationId || !events.length) return new Set();

  const productConversationSet = new Set(productConversationIds);
  const scoped = events.filter((event) => {
    if (event.conversation_id === conversationId) return true;
    if (!aggregateMissionEvents || !missionId || event.mission_id !== missionId) return false;
    // A primary product conversation aggregates specialist Worker activity
    // for its Mission, while another product branch remains isolated.
    return !event.conversation_id || !productConversationSet.has(event.conversation_id);
  });
  if (!scoped.length) return new Set();

  queryClient.setQueryData<ConversationTimelineResponse | null>(
    netsecQueryKeys.conversation.timeline(conversationId),
    (current) => {
      const merged = mergeEvents(current?.events || [], scoped);
      return {
        engagement_id: current?.engagement_id || engagementId,
        mission_id: current?.mission_id || missionId || scoped.at(-1)?.mission_id || "",
        conversation_id: current?.conversation_id || conversationId,
        events: merged,
        action_requests: current?.action_requests || [],
        event_cursor: merged.at(-1)?.event_id || current?.event_cursor || "",
      };
    },
  );
  return new Set(scoped.map((event) => event.event_id));
}

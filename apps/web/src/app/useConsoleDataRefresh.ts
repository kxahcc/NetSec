import { useCallback, useRef } from "react";
import { useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";

import { getApiBase, setApiBase as persistApiBase } from "../api";
import { quotaFormFrom } from "../app-support";
import { netsecQueryKeys } from "../product/query-keys";
import { isRuntimeV3ProductWorkspace, type WorkspaceId } from "../product/workspaces";
import { compact } from "../ui-format";
import type {
  AgentConversationListResponse,
  EngagementSummary,
  EventListResponse,
  HealthStatus,
  MCPConnectorConfigResponse,
  MissionDetailResponse,
  MissionListResponse,
  ModelProviderStatusResponse,
  OperatorIntakeHistoryResponse,
  QuotaStateResponse,
} from "../types";
import type { useConsoleLocalState } from "./useConsoleLocalState";
import type { useConsoleRemoteState } from "./useConsoleRemoteState";

type LocalConsoleState = ReturnType<typeof useConsoleLocalState>;
type RemoteConsoleState = ReturnType<typeof useConsoleRemoteState>;

export type ConsoleDataRefresh = {
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
  refreshMission: (missionId?: string, conversationId?: string) => Promise<void>;
  refreshEngagement: (
    engagementId?: string,
    options?: { silent?: boolean; includeEvents?: boolean },
  ) => Promise<void>;
};

/**
 * Imperative refresh coordinator for user actions and live events.
 *
 * Query functions live exclusively in useConsoleQueryState. This coordinator
 * only refetches domain roots and reads the resulting cache for navigation
 * decisions, so it cannot create a second API contract or remote-state copy.
 */
export function useConsoleDataRefresh({
  currentEngagementId,
  activeWorkspace,
  eventFeedTransport,
  localState,
  remoteState,
  t,
  L,
}: {
  currentEngagementId: string;
  activeWorkspace: WorkspaceId;
  eventFeedTransport: string;
  localState: LocalConsoleState;
  remoteState: RemoteConsoleState;
  responseLanguage: string;
  t: (key: string, values?: Record<string, string | number>) => string;
  L: (key: string, values?: Record<string, string | number | boolean>) => string;
}): ConsoleDataRefresh {
  const queryClient = useQueryClient();
  const selectionRef = useRef({
    engagementId: localState.currentEngagementId,
    missionId: localState.selectedMissionId,
    conversationId: localState.selectedConversationId,
    runtimeSessionId: localState.selectedRuntimeSessionId,
  });
  selectionRef.current = {
    engagementId: localState.currentEngagementId,
    missionId: localState.selectedMissionId,
    conversationId: localState.selectedConversationId,
    runtimeSessionId: localState.selectedRuntimeSessionId,
  };
  const missionRefreshSequence = useRef(0);
  const selectionGenerationRef = localState.selectionGenerationRef;

  const refreshGlobal = useCallback(
    async (options: { attemptApiFallback?: boolean } = {}) => {
      const refreshGeneration = selectionGenerationRef.current;
      const globalKeys = netsecQueryKeys.global;
      // Keep the shell refresh bounded to resources used by the shell and
      // task navigation. Knowledge and Skills own potentially expensive
      // indexes and are refreshed by their workspaces/mutations instead.
      const legacyEngagements = !isRuntimeV3ProductWorkspace(activeWorkspace);
      const globalKeysToRefresh = [
        globalKeys.health,
        globalKeys.modelProvider,
        ...(activeWorkspace === "settings"
          ? [globalKeys.systemStatus, globalKeys.modelCapabilities, globalKeys.mcpConnectors]
          : []),
        ...(legacyEngagements
          ? [globalKeys.engagements, globalKeys.missions, globalKeys.conversations]
          : []),
      ];
      await refetchQueries(queryClient, globalKeysToRefresh);
      if (refreshGeneration !== selectionGenerationRef.current) return;
      const healthPayload = cached<HealthStatus>(queryClient, globalKeys.health);
      const modelPayload = cached<ModelProviderStatusResponse>(queryClient, globalKeys.modelProvider);
      const mcpConnectorPayload = cached<MCPConnectorConfigResponse>(queryClient, globalKeys.mcpConnectors);
      const engagementCatalog = cached<{ engagements: EngagementSummary[] }>(queryClient, globalKeys.engagements);

      if (!healthPayload && options.attemptApiFallback) {
        const previousBase = getApiBase();
        const fallbackBase = persistApiBase("");
        if (fallbackBase && fallbackBase !== previousBase) {
          localState.setApiBaseState(fallbackBase);
          localState.setApiBaseDraft(fallbackBase);
          localState.setNotice(L("generated.controlPlaneFallback", { fallbackBase }));
          queryClient.removeQueries({ queryKey: ["netsec"] });
          await refreshGlobal({ attemptApiFallback: false });
          return;
        }
      }

      if (healthPayload && eventFeedTransport === "websocket" && healthPayload.websocket_supported === false) {
        localState.setEventFeedTransport("sse");
        localState.setEventFeedStatus((current) => ({ ...current, error: "" }));
      }
      // A restarted/moved control plane can serve a different build than the one
      // this tab loaded.  The page then shows stale components (and operators
      // debug a UI that no longer matches the backend), so tell them to reload
      // once per new commit instead of silently running old code.
      const buildCommit = String(healthPayload?.build?.commit || healthPayload?.build_revision || "");
      if (buildCommit && buildCommit !== "development") {
        const seenBuild = window.localStorage.getItem("netsec.v2.seenBuildCommit") || "";
        if (seenBuild && seenBuild !== buildCommit) {
          localState.setNotice(L("generated.newBuildDetected", { commit: buildCommit }));
        }
        window.localStorage.setItem("netsec.v2.seenBuildCommit", buildCommit);
      }
      if (!healthPayload && currentEngagementId) {
        queryClient.removeQueries({ queryKey: netsecQueryKeys.engagement.root(currentEngagementId) });
      }
      if (
        healthPayload &&
        currentEngagementId &&
        engagementCatalog &&
        // Same guard as the lifecycle fallback: a transiently empty catalog
        // (control-plane restart) must not be treated as "this project no
        // longer exists" and reset the operator's scope.
        engagementCatalog.engagements.length > 0 &&
        !engagementCatalog.engagements.some((item) => item.engagement_id === currentEngagementId)
      ) {
        // Validate persisted identity only after a fresh catalog fetch. Doing
        // this from render/effects races newly-created tasks whose mutation
        // has not refreshed the catalog yet.
        remoteState.resetEngagementWorkspace();
        localState.setCurrentEngagementId("");
        localState.setSelectedMissionId("");
        localState.setSelectedConversationId("");
        localState.setSelectedRuntimeSessionId("");
        localState.setSelectedRuntimeTaskId("");
        localState.setSelectedHostRunId("");
        localState.setNotice(L("generated.previousMissionMissing"));
        queryClient.removeQueries({ queryKey: netsecQueryKeys.engagement.root(currentEngagementId) });
      }
      if (!modelPayload || (activeWorkspace === "settings" && !mcpConnectorPayload)) {
        remoteState.resetEphemeralWorkspace();
      }
    },
    [L, activeWorkspace, currentEngagementId, eventFeedTransport, localState, queryClient, remoteState],
  );

  const refreshMission = useCallback(
    async (missionId = localState.selectedMissionId, conversationId = localState.selectedConversationId) => {
      const refreshGeneration = selectionGenerationRef.current;
      const refreshSequence = ++missionRefreshSequence.current;
      if (!missionId) {
        const previous = selectionRef.current;
        if (previous.missionId) queryClient.removeQueries({ queryKey: netsecQueryKeys.mission.root(previous.missionId) });
        if (previous.conversationId) {
          queryClient.removeQueries({ queryKey: netsecQueryKeys.conversation.root(previous.conversationId) });
        }
        localState.setSelectedMissionId("");
        localState.setSelectedConversationId("");
        localState.setSelectedRuntimeSessionId("");
        localState.setSelectedRuntimeTaskId("");
        return;
      }

      const missionKeys = netsecQueryKeys.mission;
      await refetchDomain(queryClient, missionKeys.root(missionId));
      const detail = cached<MissionDetailResponse>(queryClient, missionKeys.detail(missionId));
      if (
        !detail ||
        refreshSequence !== missionRefreshSequence.current ||
        refreshGeneration !== selectionGenerationRef.current
      ) return;

      const selectedConversation =
        detail.conversations.find((item) => item.conversation_id === conversationId) ||
        detail.conversations.find((item) => item.conversation_id === detail.mission.primary_conversation_id) ||
        detail.conversations[0] ||
        null;
      localState.setSelectedMissionId(detail.mission.mission_id);
      localState.setCurrentEngagementId(detail.mission.engagement_id);
      localState.setSelectedHostRunId(detail.mission.host_run_ids[0] || "");
      if (!selectedConversation) {
        localState.setSelectedConversationId("");
        return;
      }

      localState.setSelectedConversationId(selectedConversation.conversation_id);
      localState.setSelectedRuntimeSessionId(selectedConversation.runtime_session_id);
      localState.setSelectedRuntimeTaskId(selectedConversation.root_task_id || "");
      await refetchDomain(queryClient, netsecQueryKeys.conversation.root(selectedConversation.conversation_id));
    },
    [localState, queryClient, remoteState],
  );

  const refreshEngagement = useCallback(
    async (
      engagementId = currentEngagementId,
      options: { silent?: boolean; includeEvents?: boolean } = {},
    ) => {
      if (!engagementId) return;
      const refreshGeneration = selectionGenerationRef.current;
      // Explicit actions already own their loading state through runAction.
      // Background reconciliation must never lock the entire Agent composer.
      await queryClient.refetchQueries({ queryKey: netsecQueryKeys.global.engagements, type: "active" });
      if (refreshGeneration !== selectionGenerationRef.current) return;
      const engagementCatalog = cached<{ engagements: EngagementSummary[] }>(
        queryClient,
        netsecQueryKeys.global.engagements,
      );
      if (
        engagementCatalog &&
        engagementCatalog.engagements.length > 0 &&
        !engagementCatalog.engagements.some((item) => item.engagement_id === engagementId)
      ) {
        remoteState.resetEngagementWorkspace();
        localState.setCurrentEngagementId("");
        localState.setSelectedMissionId("");
        localState.setSelectedConversationId("");
        localState.setSelectedRuntimeSessionId("");
        localState.setSelectedRuntimeTaskId("");
        localState.setSelectedHostRunId("");
        localState.setNotice(L("generated.previousMissionMissing"));
        return;
      }

      await refetchEngagementDomain(queryClient, engagementId, options.includeEvents !== false);
      if (refreshGeneration !== selectionGenerationRef.current) return;
      const engagementKeys = netsecQueryKeys.engagement;
      const eventPayload = options.includeEvents === false
        ? null
        : cached<EventListResponse>(queryClient, engagementKeys.events(engagementId));
      const operatorIntakePayload = cached<OperatorIntakeHistoryResponse>(
        queryClient,
        engagementKeys.operatorIntake(engagementId),
      );
      const quotaPayload = cached<QuotaStateResponse>(queryClient, engagementKeys.quotas(engagementId));
      const conversationPayload = cached<AgentConversationListResponse>(
        queryClient,
        engagementKeys.conversations(engagementId),
      );
      const missionPayload = cached<MissionListResponse>(queryClient, engagementKeys.missions(engagementId));

      if (eventPayload) {
        const nextCursor = eventPayload.next_cursor || eventPayload.events[eventPayload.events.length - 1]?.event_id || "";
        localState.setEventCursor(nextCursor);
        localState.setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          lastNewEventCount: eventPayload.event_count,
          totalEventCount: eventPayload.total_event_count,
          hasMore: eventPayload.has_more,
          cursorFound: eventPayload.cursor_found,
          error: "",
        }));
      }
      if (operatorIntakePayload?.latest_plan) {
        localState.setOperatorIntakeNotice(
          t("cockpit.restored", { planId: compact(operatorIntakePayload.latest_plan.plan_id, 18) }),
        );
      }
      if (quotaPayload) {
        localState.setQuotaForm((current) => ({ ...current, quotas: quotaFormFrom(quotaPayload.active_quotas) }));
      }
      if (missionPayload) {
        const engagementMissions = missionPayload.missions || [];
        const currentSelection = selectionRef.current;
        const selectedConversationMissionId = conversationPayload?.conversations?.find(
          (conversation) => conversation.conversation_id === currentSelection.conversationId,
        )?.mission_id;
        // Only re-anchor a mission when the operator actually has a mission /
        // conversation selected.  A project-level selection is a real scope:
        // inferring a mission from a leftover runtime session id made the
        // report / deep-test scope jump back to the previous ASM/Host mission.
        const hasMissionScope = Boolean(currentSelection.missionId || currentSelection.conversationId);
        const preferredMission = hasMissionScope
          ? engagementMissions.find((mission) => mission.mission_id === selectedConversationMissionId) ||
            engagementMissions.find(
              (mission) => mission.primary_conversation_id === currentSelection.conversationId,
            ) ||
            engagementMissions.find((mission) => mission.mission_id === currentSelection.missionId)
          : undefined;
        if (
          preferredMission &&
          refreshGeneration === selectionGenerationRef.current &&
          currentSelection.engagementId === engagementId
        ) {
          await refreshMission(preferredMission.mission_id, currentSelection.conversationId);
        }
      }
    },
    [L, currentEngagementId, localState, queryClient, refreshMission, remoteState, t],
  );

  return { refreshGlobal, refreshMission, refreshEngagement };
}

async function refetchDomain(queryClient: QueryClient, queryKey: QueryKey): Promise<void> {
  await queryClient.refetchQueries({ queryKey, type: "active" });
}

async function refetchQueries(queryClient: QueryClient, queryKeys: QueryKey[]): Promise<void> {
  await Promise.all(
    queryKeys.map((queryKey) => queryClient.refetchQueries({ queryKey, exact: true, type: "active" })),
  );
}

const ENGAGEMENT_NAVIGATION_DOMAINS = new Set([
  "missions",
  "conversations",
  "flow",
  "runtime",
  "host-runs",
  "evidence",
  "assets",
  "web-assessment",
  "asset-graph",
]);

async function refetchEngagementDomain(
  queryClient: QueryClient,
  engagementId: string,
  includeEvents: boolean,
): Promise<void> {
  // Navigation/refresh refetches a bounded, cheap domain set instead of every
  // active query under the engagement root.  Heavy read-models (events,
  // readiness, conformance, framework state, worker-pool, memory, audit,
  // lifecycle) are owned by their workspaces and by the event feed, which
  // invalidates exactly the affected keys per event.  Refetching them all on
  // every task switch was the main source of slow page loads and stale
  // "nothing changed" switches.
  await queryClient.refetchQueries({
    queryKey: netsecQueryKeys.engagement.root(engagementId),
    type: "active",
    predicate: (query) => {
      const domain = String((query.queryKey[3] as string) || "");
      if (!includeEvents && domain === "events") return false;
      return ENGAGEMENT_NAVIGATION_DOMAINS.has(domain);
    },
  });
}

function cached<T>(queryClient: QueryClient, queryKey: QueryKey): T | null {
  return queryClient.getQueryData<T | null>(queryKey) ?? null;
}

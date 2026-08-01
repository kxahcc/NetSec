import type { QueryKey } from "@tanstack/react-query";

import { netsecQueryKeys } from "./query-keys";
import type { AgentEvent } from "../types";

export type EventRefreshTarget = {
  queryKey: QueryKey;
  exact?: boolean;
};

const TELEMETRY_EVENT_TYPES = new Set([
  "agent_runtime.task_heartbeat",
  "agent_runtime.worker_pool_runner_heartbeat",
  "agent_runtime.scheduler_tick",
]);

/**
 * Maps durable Agent events to the smallest affected server-state queries.
 * The event stream itself is updated separately and never needs invalidation.
 */
export function refreshTargetsForAgentEvent(
  event: AgentEvent,
  fallback: { missionId?: string; conversationId?: string } = {},
): EventRefreshTarget[] {
  const type = event.event_type;
  if (!type || TELEMETRY_EVENT_TYPES.has(type) || type.endsWith("_heartbeat")) return [];

  const engagementId = event.engagement_id;
  const missionId = event.mission_id || fallback.missionId || "";
  const conversationId = event.conversation_id || fallback.conversationId || "";
  const targets: EventRefreshTarget[] = [];
  const add = (queryKey: QueryKey, exact = true) => targets.push({ queryKey, exact });
  const addTimeline = () => {
    if (conversationId) add(netsecQueryKeys.conversation.timeline(conversationId));
  };
  const addMissionDetail = () => {
    if (missionId) add(netsecQueryKeys.mission.detail(missionId));
  };
  const addMissionCatalogs = () => {
    add(netsecQueryKeys.engagement.missions(engagementId));
    add(netsecQueryKeys.engagement.conversations(engagementId));
    add(netsecQueryKeys.global.missions);
    add(netsecQueryKeys.global.conversations);
  };
  const addCurrentConversationCatalog = () => {
    add(netsecQueryKeys.engagement.conversations(engagementId));
  };
  const addCurrentMissionCatalogs = () => {
    add(netsecQueryKeys.engagement.missions(engagementId));
    addCurrentConversationCatalog();
  };
  const addRuntime = () => {
    add(netsecQueryKeys.engagement.runtime(engagementId));
    // Cockpit detail is a server projection of the same Runtime tasks. An
    // exact snapshot invalidation alone leaves the right rail stale until the
    // selected task id changes.
    add(["netsec", "engagement", engagementId, "runtime", "sessions"], false);
  };

  if (type.startsWith("action_request.")) {
    if (conversationId) add(netsecQueryKeys.conversation.actionRequests(conversationId));
    addTimeline();
    addMissionDetail();
    addMissionCatalogs();
    addRuntime();
    add(netsecQueryKeys.engagement.frameworkState(engagementId));
    return uniqueTargets(targets);
  }

  if (type === "operator.message") {
    addTimeline();
    add(netsecQueryKeys.engagement.conversationMemory(engagementId));
    return uniqueTargets(targets);
  }

  if (type.startsWith("operator_intake.")) {
    add(netsecQueryKeys.engagement.operatorIntake(engagementId));
    addMissionCatalogs();
    addMissionDetail();
    addTimeline();
    addRuntime();
    return uniqueTargets(targets);
  }

  if (
    type.startsWith("assets.") ||
    type.startsWith("passive_discovery.") ||
    type.startsWith("web_surface.") ||
    type === "agent_runtime.asset_discoveries_committed" ||
    type === "agent_runtime.web_assessment_committed" ||
    type === "agent_runtime.web_output_rejected"
  ) {
    add(netsecQueryKeys.engagement.assets(engagementId));
    add(netsecQueryKeys.engagement.flow(engagementId));
    add(netsecQueryKeys.engagement.webAssessment(engagementId));
    add(netsecQueryKeys.engagement.assetGraph(engagementId));
    add(netsecQueryKeys.engagement.evidence(engagementId));
    add(netsecQueryKeys.engagement.readiness(engagementId));
    addMissionDetail();
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type === "targets.selected" || type === "handoffs.previewed" || type.startsWith("host_run.")) {
    add(netsecQueryKeys.engagement.hostRuns(engagementId));
    add(netsecQueryKeys.engagement.hostEvidenceSyncs(engagementId));
    add(netsecQueryKeys.engagement.flow(engagementId));
    add(netsecQueryKeys.engagement.evidence(engagementId));
    addRuntime();
    addMissionCatalogs();
    addMissionDetail();
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type.startsWith("report.")) {
    add(["netsec", "engagement", engagementId, "report"], false);
    if (missionId) add(["netsec", "mission", missionId, "conversation"], false);
    addMissionDetail();
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type.startsWith("skill.")) {
    add(netsecQueryKeys.global.skills);
    add(netsecQueryKeys.global.skillDrafts);
    add(netsecQueryKeys.engagement.skillSelection(engagementId));
    if (missionId) add(netsecQueryKeys.mission.skillSelection(missionId, conversationId));
    addMissionDetail();
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type.startsWith("knowledge.") || type.startsWith("agent_context.knowledge")) {
    add(netsecQueryKeys.global.knowledgeCatalog);
    add(netsecQueryKeys.global.knowledgeIndexRuns);
    if (missionId) add(netsecQueryKeys.mission.knowledgeSelection(missionId, conversationId));
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type.startsWith("agent_context.skills")) {
    add(netsecQueryKeys.engagement.skillSelection(engagementId));
    if (missionId) add(netsecQueryKeys.mission.skillSelection(missionId, conversationId));
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type.startsWith("agent_framework.")) {
    add(netsecQueryKeys.engagement.frameworkState(engagementId));
    add(netsecQueryKeys.engagement.frameworkRuns(engagementId));
    addMissionDetail();
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type.startsWith("agent_action.")) {
    add(netsecQueryKeys.engagement.agentActions(engagementId));
    add(netsecQueryKeys.engagement.evidence(engagementId));
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type.startsWith("agent_runtime.model_call_") || type.startsWith("agent_runtime.tool_call_")) {
    // Model telemetry changes only the conversation activity feed. Refetching
    // the full Runtime/Cockpit projection four times per model turn made the
    // UI feel stalled without changing any task state.
    addTimeline();
    return uniqueTargets(targets);
  }

  if (
    type === "agent_runtime.worker_context_planned" ||
    type === "agent_runtime.task_execution_envelope_loaded" ||
    type === "agent_runtime.context_assembly_started" ||
    type === "agent_runtime.context_assembly_completed" ||
    type === "agent_runtime.context_assembly_failed" ||
    type === "agent_runtime.production_service_handler_started" ||
    type === "agent_runtime.production_service_handler_completed" ||
    type === "agent_runtime.tool_loop_turn_recorded" ||
    type === "agent_runtime.observation_feedback_recorded" ||
    type === "agent_runtime.worker_reported" ||
    type === "agent_runtime.host_stage_llm_execution_planned" ||
    type === "agent_runtime.host_stage_observation_feedback" ||
    type === "agent_runtime.host_stage_node_executed" ||
    type === "agent_runtime.host_stage_run_completed"
  ) {
    // These are conversation/activity records. The same control-plane
    // transaction emits a task_updated/task_released event for durable task
    // state. Invalidating Runtime plus four mission catalogs for every
    // lifecycle record multiplied one Worker turn into dozens of GETs.
    addTimeline();
    return uniqueTargets(targets);
  }

  if (type.startsWith("agent_runtime.")) {
    addRuntime();
    if (type === "agent_runtime.task_updated" || type === "agent_runtime.task_released") {
      // The current-engagement conversation row owns the live status badge.
      // Global mission catalogs do not change when an existing task advances.
      addCurrentConversationCatalog();
    } else if (type === "agent_runtime.task_created") {
      addCurrentMissionCatalogs();
    } else if (type.startsWith("agent_runtime.session_")) {
      addMissionCatalogs();
      addMissionDetail();
      addTimeline();
    } else if (type.startsWith("agent_runtime.host_")) {
      addCurrentMissionCatalogs();
      addMissionDetail();
      addTimeline();
    }
    if (type.includes("evidence") || type.includes("judge")) {
      add(netsecQueryKeys.engagement.evidence(engagementId));
      add(netsecQueryKeys.engagement.hostEvidenceSyncs(engagementId));
    }
    return uniqueTargets(targets);
  }

  if (type === "quotas.adjusted") add(netsecQueryKeys.engagement.quotas(engagementId));
  addMissionDetail();
  addTimeline();
  return uniqueTargets(targets);
}

function uniqueTargets(targets: EventRefreshTarget[]): EventRefreshTarget[] {
  const seen = new Set<string>();
  return targets.filter((target) => {
    const identity = `${target.exact === false ? "prefix" : "exact"}:${JSON.stringify(target.queryKey)}`;
    if (seen.has(identity)) return false;
    seen.add(identity);
    return true;
  });
}

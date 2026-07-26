import { api } from "../api";
import { optionalInt, splitListText } from "../app-support";
import type {
  EngagementAgentFrameworkStateResponse,
  EngagementAgentGraphRunResponse,
} from "../types";
import { compact } from "../ui-format";

export interface AgentFrameworkRunForm {
  explicitGoal: string;
  maxNodes: string;
  approvedInterruptIds: string;
  branchId: string;
  requireLangGraph: boolean;
}

export interface UseAgentFrameworkActionsInput {
  currentEngagementId: string;
  form: AgentFrameworkRunForm;
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  setLastAgentFrameworkRun: (payload: EngagementAgentGraphRunResponse | null) => void;
  setAgentFrameworkState: (payload: EngagementAgentFrameworkStateResponse | null) => void;
  setAgentFrameworkNotice: (message: string) => void;
  refreshEngagement: (
    engagementId?: string,
    options?: { silent?: boolean; includeEvents?: boolean },
  ) => Promise<void>;
}

export function useAgentFrameworkActions({
  currentEngagementId,
  form,
  L,
  setLastAgentFrameworkRun,
  setAgentFrameworkState,
  setAgentFrameworkNotice,
  refreshEngagement,
}: UseAgentFrameworkActionsInput) {
  function requireEngagement() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    return currentEngagementId;
  }

  async function dryRunAgentFrameworkGraph() {
    const engagementId = requireEngagement();
    const payload = (await api.dryRunEngagementAgentFrameworkGraph(engagementId, {
      explicit_goal: form.explicitGoal.trim(),
      max_nodes: optionalInt(form.maxNodes) ?? 12,
      approved_interrupt_ids: splitListText(form.approvedInterruptIds),
      branch_id: form.branchId.trim(),
      require_langgraph: form.requireLangGraph,
      actor_id: "operator",
      reason: "web console requested engagement-backed Agent graph dry-run",
    })) as EngagementAgentGraphRunResponse;
    setLastAgentFrameworkRun(payload);
    setAgentFrameworkState(payload.state);
    setAgentFrameworkNotice(
      `Graph ${payload.graph_run.status}: ${payload.graph_run.final_state.current_node} / ${compact(payload.graph_run.final_state.next_action, 120)}.`,
    );
    await refreshEngagement(engagementId, { silent: true });
  }

  async function runAgentFrameworkGraph() {
    const engagementId = requireEngagement();
    const payload = (await api.runEngagementAgentFrameworkGraph(engagementId, {
      explicit_goal: form.explicitGoal.trim(),
      max_nodes: optionalInt(form.maxNodes) ?? 12,
      approved_interrupt_ids: splitListText(form.approvedInterruptIds),
      branch_id: form.branchId.trim(),
      require_langgraph: true,
      handler_mode: "production_plan",
      actor_id: "operator",
      reason: "web console requested engagement-backed Agent graph production-plan run",
    })) as EngagementAgentGraphRunResponse;
    setLastAgentFrameworkRun(payload);
    setAgentFrameworkState(payload.state);
    const hostStageSummary = payload.host_stage_materializations?.length
      ? L("generated.hostStageBoardRunSTaskRefS", { value1: payload.host_stage_materializations.length, value2: countHostStageTaskRefs(
            payload.host_stage_materializations,
          ) })
      : "";
    setAgentFrameworkNotice(
      L("generated.productionGraph", { value1: payload.graph_run.status, value2: payload.graph_run.final_state.current_node, value3: compact(
          payload.graph_run.final_state.next_action,
          120,
        ), value4: hostStageSummary }),
    );
    await refreshEngagement(engagementId, { silent: true });
  }

  return {
    dryRunAgentFrameworkGraph,
    runAgentFrameworkGraph,
  };
}

function countHostStageTaskRefs(
  materializations: EngagementAgentGraphRunResponse["host_stage_materializations"],
) {
  return (materializations || []).reduce(
    (total, item) => total + item.created_task_ids.length + item.reused_task_ids.length,
    0,
  );
}

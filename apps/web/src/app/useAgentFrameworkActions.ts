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
  runSafeWorkerLoop: boolean;
  safeWorkerLoopDryRun: boolean;
  safeWorkerLoopIncludePlanned: boolean;
  safeWorkerLoopRounds: string;
  safeWorkerLoopMaxTasks: string;
}

export interface UseAgentFrameworkActionsInput {
  currentEngagementId: string;
  form: AgentFrameworkRunForm;
  L: (zh: string, en: string) => string;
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
      post_graph_dispatch: {
        enabled: form.runSafeWorkerLoop,
        dry_run: form.safeWorkerLoopDryRun,
        include_planned: form.safeWorkerLoopIncludePlanned,
        max_rounds: optionalInt(form.safeWorkerLoopRounds) ?? 3,
        max_tasks: optionalInt(form.safeWorkerLoopMaxTasks) ?? 4,
        reason: "web console requested safe worker loop after Agent graph production-plan run",
      },
      actor_id: "operator",
      reason: "web console requested engagement-backed Agent graph production-plan run",
    })) as EngagementAgentGraphRunResponse;
    setLastAgentFrameworkRun(payload);
    const postDispatch = payload.post_graph_dispatch;
    setAgentFrameworkState(postDispatch?.state_after_dispatch || payload.state);
    const postDispatchSummary = postDispatch?.skipped
      ? L(
          ` 后续调度已跳过：${postDispatch.skipped_reason || "暂无原因"}。`,
          ` Post-dispatch skipped: ${postDispatch.skipped_reason || "not available"}.`,
        )
      : postDispatch?.loop
        ? L(
            ` 自动推进在 ${postDispatch.loop.stop_reason} 停止：执行 ${postDispatch.loop.metrics.executed_task_count || 0} 个任务，轮次 ${postDispatch.loop.metrics.round_count || 0}。`,
            ` Safe loop ${postDispatch.loop.stop_reason}: ${postDispatch.loop.metrics.executed_task_count || 0} task(s), ${postDispatch.loop.metrics.round_count || 0} round(s).`,
          )
        : "";
    const hostStageSummary = postDispatch?.host_stage_materializations?.length
      ? L(
          ` Host 阶段已同步 ${postDispatch.host_stage_materializations.length} 个 run，任务引用 ${countHostStageTaskRefs(
            postDispatch.host_stage_materializations,
          )} 个。`,
          ` Host stage board ${postDispatch.host_stage_materializations.length} run(s), ${countHostStageTaskRefs(
            postDispatch.host_stage_materializations,
          )} task ref(s).`,
        )
      : "";
    setAgentFrameworkNotice(
      L(
        `Agent 流程已完成一次推进：${payload.graph_run.status}，当前节点 ${payload.graph_run.final_state.current_node}，下一步 ${compact(
          payload.graph_run.final_state.next_action,
          120,
        )}。${postDispatchSummary}${hostStageSummary}`,
        `Production graph ${payload.graph_run.status}: ${payload.graph_run.final_state.current_node} / ${compact(
          payload.graph_run.final_state.next_action,
          120,
        )}.${postDispatchSummary}${hostStageSummary}`,
      ),
    );
    await refreshEngagement(engagementId, { silent: true });
  }

  return {
    dryRunAgentFrameworkGraph,
    runAgentFrameworkGraph,
  };
}

function countHostStageTaskRefs(
  materializations: NonNullable<EngagementAgentGraphRunResponse["post_graph_dispatch"]>["host_stage_materializations"],
) {
  return (materializations || []).reduce(
    (total, item) => total + item.created_task_ids.length + item.reused_task_ids.length,
    0,
  );
}

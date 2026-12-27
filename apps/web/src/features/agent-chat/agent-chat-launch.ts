import type { QueryClient } from "@tanstack/react-query";

import { clearAgentDraft } from "../../product/handoff";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import type {
  WorkSessionExecutionDefaults,
  WorkSessionRunCreateRequest,
} from "../../types/product-v3";

export async function invalidateAgentSession(
  queryClient: QueryClient,
  projectId: string,
  sessionId: string,
): Promise<void> {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: productQueryKeys.workSessions(undefined, "agent_chat") }),
    queryClient.invalidateQueries({ queryKey: productQueryKeys.workSessions(projectId, "agent_chat") }),
    queryClient.invalidateQueries({ queryKey: productQueryKeys.workSession(sessionId) }),
    queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] }),
    queryClient.invalidateQueries({ queryKey: ["product-v3", "tasks"] }),
  ]);
}

export async function startAgentRun({
  queryClient,
  projectId,
  sessionId,
  text,
  locale,
  requestContext,
  executionDefaults,
}: {
  queryClient: QueryClient;
  projectId: string;
  sessionId: string;
  text: string;
  locale: "zh-CN" | "en-US";
  executionDefaults?: WorkSessionExecutionDefaults;
  requestContext: Pick<
    WorkSessionRunCreateRequest,
    | "target_context"
    | "continuity_mode"
    | "adapter_id"
    | "task_type"
    | "environment_profile"
    | "capability_packs"
    | "model_route"
    | "reasoning_effort"
    | "max_steps"
    | "max_cost_usd"
    | "max_uncached_tokens"
    | "max_tool_calls"
    | "memory_policy"
  >;
}) {
  if (executionDefaults) {
    const current = await productApi.getWorkSession(sessionId);
    if (
      JSON.stringify(current.session.execution_defaults)
      !== JSON.stringify(executionDefaults)
    ) {
      await productApi.updateWorkSession(sessionId, {
        execution_defaults: executionDefaults,
      });
    }
  }
  const launched = await productApi.startWorkSessionRun(sessionId, {
    project_id: projectId,
    objective: text,
    response_language: locale,
    preset_id: "main",
    ...requestContext,
    title: text.slice(0, 120),
  });
  await invalidateAgentSession(queryClient, projectId, sessionId);
  clearAgentDraft({ projectId, sessionId });
  return launched;
}

export type AgentActionDecision = "approve" | "reject" | "complete";

type AsyncAction = (..._args: unknown[]) => Promise<void>;

/**
 * Legacy Agent Action mutations were hosted by the retired V2 execution API.
 * Runtime V3 owns actionable work through run approvals and solver steps, so
 * these callbacks remain only as inert compatibility surfaces for historical
 * read-only projections.
 */
export function useAgentActionQueueActions(_input: unknown) {
  const disabled: AsyncAction = async () => undefined;
  return {
    decideAgentAction: disabled,
    previewAgentActionRetry: disabled,
    runAgentActionRetry: disabled,
    focusHostAgentAction: disabled,
    prepareResumeFromHostAction: disabled,
    syncHostEvidenceFromAction: disabled,
  };
}

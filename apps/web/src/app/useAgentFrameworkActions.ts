type AsyncAction = (..._args: unknown[]) => Promise<void>;

/** V2 LangGraph execution is retired; Runtime V3 runs are started through the V3 API. */
export function useAgentFrameworkActions(_input: unknown) {
  const disabled: AsyncAction = async () => undefined;
  return {
    dryRunAgentFrameworkGraph: disabled,
    runAgentFrameworkGraph: disabled,
  };
}

import type {
  WorkSessionExecutionDefaults,
} from "../../types/product-v3";
import type { ProfessionalTaskSubmission } from "./professional-submission";

export function professionalExecutionDefaults(
  values: ProfessionalTaskSubmission,
  existing?: WorkSessionExecutionDefaults | null,
): WorkSessionExecutionDefaults {
  return {
    model_route: values.model_route,
    reasoning_effort: values.reasoning_effort,
    environment_profile: values.environment_profile,
    capability_packs: values.capability_packs,
    max_steps: values.max_steps,
    max_cost_usd: values.max_cost_usd,
    max_uncached_tokens: values.max_uncached_tokens,
    max_tool_calls: values.max_tool_calls,
    allowed_model_routes: existing?.allowed_model_routes || [],
    allowed_environment_profiles: existing?.allowed_environment_profiles || [],
    allowed_capability_packs: existing?.allowed_capability_packs || [],
    memory_policy: values.memory_mode ? { mode: values.memory_mode } : {},
  };
}

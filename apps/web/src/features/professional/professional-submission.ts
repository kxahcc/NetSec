import type { ModelProviderRoute } from "../../types/system";
import type { ProductMemoryMode } from "../../types/product-v3";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";

export type ProfessionalTaskSubmission = {
  title: string;
  objective: string;
  task_type: string;
  preset_id: string;
  agent_role: string;
  agent_profile_id: string;
  target_context: "lab" | "live" | "competition";
  continuity_mode: "single_run" | "sustained";
  verification_mode: "report" | "flag" | "evaluator" | "trace" | "repair";
  environment_profile: string;
  capability_packs: string[];
  adapter_id: string;
  task_package: string;
  max_steps: number;
  max_cost_usd: number | null;
  max_uncached_tokens: number | null;
  max_tool_calls: number | null;
  model_choice_id: string;
  model_route: ModelProviderRoute | null;
  reasoning_effort: string;
  memory_mode: "" | ProductMemoryMode;
  target: string;
  resource_scope_targets: string[];
};

export function lines(value: unknown): string[] {
  const rows = Array.isArray(value)
    ? value
    : String(value || "").split(/\r?\n|,/);
  return rows.map((item) => String(item).trim()).filter(Boolean);
}

export function buildProfessionalTaskSubmission(
  values: Record<string, unknown>,
  catalog: RuntimeV3CatalogResponse,
): ProfessionalTaskSubmission {
  const role = catalog.roles.find(
    (item) => (item.profile_id || item.role) === values.role_profile_id,
  ) || null;
  const adapter = catalog.adapters.find(
    (item) => item.adapter_id === values.adapter_id,
  ) || null;
  const objective = String(values.objective || "").trim();
  const target = adapter?.target_lifecycle === "ephemeral"
    || adapter?.target_mode === "none"
    ? ""
    : adapter?.target_mode === "fixed"
      ? String(adapter.target || "").trim()
      : String(values.target || "").trim();
  return {
    title: String(values.title || "").trim() || objective.slice(0, 80),
    objective,
    task_type: String(values.task_type || catalog.default_task_type),
    preset_id: String(values.preset_id || catalog.default_preset_id),
    agent_role: role?.role || "",
    agent_profile_id: role?.profile_id || "",
    target_context: (values.target_context || catalog.default_target_context) as ProfessionalTaskSubmission["target_context"],
    continuity_mode: (values.continuity_mode || catalog.default_continuity_mode) as ProfessionalTaskSubmission["continuity_mode"],
    verification_mode: (values.verification_mode || catalog.default_delivery_mode) as ProfessionalTaskSubmission["verification_mode"],
    environment_profile: String(values.environment_profile || ""),
    capability_packs: Array.isArray(values.capability_packs)
      ? values.capability_packs.map(String)
      : [],
    adapter_id: String(values.adapter_id || ""),
    task_package: String(values.task_package || "").trim(),
    max_steps: Number(values.max_steps || catalog.default_max_steps || 96),
    max_cost_usd: typeof values.max_cost_usd === "number" ? values.max_cost_usd : null,
    max_uncached_tokens: typeof values.max_uncached_tokens === "number" ? values.max_uncached_tokens : null,
    max_tool_calls: typeof values.max_tool_calls === "number" ? values.max_tool_calls : null,
    model_choice_id: String(values.model_choice_id || ""),
    model_route: (values.model_route as ModelProviderRoute | null | undefined) || null,
    reasoning_effort: String(values.reasoning_effort || ""),
    memory_mode: (values.memory_mode || "") as "" | ProductMemoryMode,
    target,
    resource_scope_targets: lines(values.resource_scope_targets),
  };
}

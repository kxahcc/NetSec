import type { ProfessionalDraft } from "../../product/handoff";
import type { AssessmentTemplateView } from "../../types/product-v3";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";

function lines(value: unknown): string[] {
  const rows = Array.isArray(value) ? value : String(value || "").split(/\r?\n|,/);
  return rows.map((item) => String(item).trim()).filter(Boolean);
}

export function draftFromFormValues(
  projectId: string,
  values: Record<string, unknown>,
  catalog: RuntimeV3CatalogResponse,
): ProfessionalDraft {
  const role = catalog.roles.find(
    (item) => (item.profile_id || item.role) === values.role_profile_id,
  ) || null;
  return {
    projectId,
    title: String(values.title || ""),
    objective: String(values.objective || ""),
    task_type: String(values.task_type || catalog.default_task_type),
    preset_id: String(values.preset_id || catalog.default_preset_id),
    role_profile_id: role?.profile_id || String(values.role_profile_id || ""),
    target_context: (values.target_context || catalog.default_target_context) as ProfessionalDraft["target_context"],
    continuity_mode: (values.continuity_mode || catalog.default_continuity_mode) as ProfessionalDraft["continuity_mode"],
    verification_mode: (values.verification_mode || catalog.default_delivery_mode) as ProfessionalDraft["verification_mode"],
    environment_profile: String(values.environment_profile || ""),
    capability_packs: Array.isArray(values.capability_packs) ? values.capability_packs.map(String) : [],
    adapter_id: String(values.adapter_id || ""),
    task_package: String(values.task_package || ""),
    max_steps: Number(values.max_steps || catalog.default_max_steps || 96),
    max_cost_usd: typeof values.max_cost_usd === "number" ? values.max_cost_usd : null,
    max_uncached_tokens: typeof values.max_uncached_tokens === "number" ? values.max_uncached_tokens : null,
    max_tool_calls: typeof values.max_tool_calls === "number" ? values.max_tool_calls : null,
    model_choice_id: String(values.model_choice_id || ""),
    reasoning_effort: String(values.reasoning_effort || ""),
    memory_mode: String(values.memory_mode || "") as ProfessionalDraft["memory_mode"],
    target: String(values.target || ""),
    resource_scope_targets: lines(values.resource_scope_targets),
  };
}

export function draftFromAssessmentTemplate(
  projectId: string,
  template: AssessmentTemplateView,
  copy: { title: string; description: string },
  roots: string[],
): ProfessionalDraft {
  const contract = template.default_delivery_contract;
  return {
    projectId,
    title: copy.title,
    objective: copy.description,
    task_type: contract?.task_type || "recon",
    preset_id: contract?.preset_id || template.suggested_preset_ids[0] || "assessment",
    role_profile_id: template.suggested_agent_profile_ids[0] || "",
    target_context: contract?.target_context || "lab",
    continuity_mode: contract?.continuity_mode || "single_run",
    verification_mode: contract?.verification_mode || "report",
    environment_profile: contract?.environment_profile || "",
    capability_packs: contract?.capability_packs?.length
      ? contract.capability_packs
      : template.suggested_capability_packs,
    adapter_id: contract?.adapter_id || "",
    task_package: contract?.task_package || "",
    max_steps: 96,
    max_cost_usd: null,
    max_uncached_tokens: null,
    max_tool_calls: null,
    model_choice_id: "",
    reasoning_effort: "",
    memory_mode: "",
    target: roots[0] || "",
    resource_scope_targets: [],
  };
}

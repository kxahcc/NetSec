import type {
  ProductResourceOptions,
  WorkSessionRecord,
} from "../../types/product-v3";
import type {
  RuntimeV3CatalogPreset,
  RuntimeV3CatalogResponse,
} from "../../types/runtime-v3";
import { allowedTaskPackIds } from "../task-config/task-run-policy";

export function deliveryLabel(L: (key: string) => string, mode: string): string {
  const key = `r3.professional.delivery.${mode || "report"}`;
  const label = L(key);
  return label === key ? mode || L("r3.common.notAvailable") : label;
}

export function presetLabel(L: (key: string) => string, presetId: string): string {
  if (!presetId) return "";
  const key = `r3.professional.preset.${presetId}`;
  const label = L(key);
  return label === key ? presetId : label;
}

export function presetOptions(
  L: (key: string) => string,
  presets: RuntimeV3CatalogPreset[],
): { value: string; label: string }[] {
  return presets.map((preset) => {
    const key = `r3.professional.preset.${preset.preset_id}`;
    const localized = L(key);
    return {
      value: preset.preset_id,
      label: localized === key ? preset.title || preset.preset_id : localized,
    };
  });
}

export function sessionTitle(
  session: WorkSessionRecord,
  L: (key: string) => string,
): string {
  return session.title || session.objective || L("r3.professional.taskTitle");
}

export function allowedPackIds(
  catalog: RuntimeV3CatalogResponse,
  resourceOptions: ProductResourceOptions,
  environmentProfile: string,
): Set<string> {
  return allowedTaskPackIds(catalog, resourceOptions, environmentProfile);
}

export function environmentPolicyAllows(
  resourceOptions: ProductResourceOptions,
  profileId: string,
): boolean {
  if (resourceOptions.policy.environment_profiles.mode === "all_installed") return true;
  return resourceOptions.policy.environment_profiles.mode === "allowlist"
    && resourceOptions.policy.environment_profiles.ids.includes(profileId);
}

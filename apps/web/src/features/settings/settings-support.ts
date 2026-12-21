import type { Localizer } from "../../i18n";
import type { RoleModelProviderStatus } from "../../types";

export type ApiProviderPreset = {
  provider: string;
  label?: string;
  notes?: string;
  family?: string | null;
  backend?: string | null;
  default_base_url?: string | null;
  default_api_path?: string | null;
  default_auth_env?: string | null;
};

export const RISK_MODE_DESCRIPTION_KEYS: Record<string, string> = {
  safe_mode: "settings.risk.safe_mode.description",
  manual_review: "settings.risk.manual_review.description",
  open_mode: "settings.risk.open_mode.description",
};

export function roleLabel(role: string, L: Localizer) {
  const v3Key = `runtimeV3.role.${role}.label`;
  const v3Label = L(v3Key);
  if (v3Label !== v3Key) return v3Label;
  return role;
}

export function roleDescription(role: string, L: Localizer) {
  const v3Key = `runtimeV3.role.${role}.description`;
  const v3Description = L(v3Key);
  return v3Description === v3Key ? "" : v3Description;
}

function localizedValue(L: Localizer, key: string, fallback: string): string {
  const translated = L(key);
  return translated !== key ? translated : fallback;
}

export function shortStatusLabel(value: string | null | undefined, L: Localizer) {
  const status = value || "";
  const normalized = status === "warn" ? "warning" : status;
  return normalized
    ? localizedValue(L, `settings.status.${normalized}`, status)
    : L("generated.unknown");
}

export function settingsActionLabel(value: string, L: Localizer) {
  // Settings warnings are platform diagnostics, not model-authored target data.
  // Translate the stable V3 diagnostic codes/phrases and keep unknown text verbatim.
  if (/litellm_dependency_unavailable_using_compatible_backend/i.test(value)) return L("settings.action.litellmFallback");
  if (/litellm_dependency_unavailable/i.test(value)) return L("settings.action.litellmMissing");
  if (/LiteLLM backend selected but the Python package is not importable/i.test(value)) return L("settings.action.litellmMissing");
  if (/Provider route is not configured/i.test(value)) return L("settings.action.providerRouteMissing");
  if (/Recorded replay fixture is not configured|selected file does not exist/i.test(value)) {
    return L("settings.action.recordedFixtureMissing");
  }
  return value;
}

export function storageBackendLabel(value: string | null | undefined, L: Localizer) {
  const backend = value || "";
  return backend
    ? localizedValue(L, `settings.storage.${backend}`, backend)
    : L("settings.storage.unknown");
}

export function providerFamilyLabel(value: string | null | undefined, L: Localizer) {
  const normalized = String(value || "auto").toLowerCase();
  return localizedValue(L, `settings.family.${normalized}`, value || L("settings.family.auto"));
}

export function providerRegionLabel(value: string | null | undefined, L: Localizer) {
  const normalized = String(value || "global").toLowerCase();
  return localizedValue(L, `settings.region.${normalized}`, value || L("settings.region.global"));
}

export function providerRegionKey(preset?: ApiProviderPreset | null): "cn" | "global" | "local" | "custom" {
  const family = String(preset?.family || "").trim().toLowerCase();
  if (family === "domestic_cloud") return "cn";
  if (family === "local") return "local";
  if (family === "custom_endpoint") return "custom";
  return "global";
}

export function providerDescriptionKey(providerId: string | null | undefined): string {
  const normalized = String(providerId || "").trim().toLowerCase();
  return `settings.provider.${normalized}.description`;
}

export function routeSelectionLabel(value: string | null | undefined, L: Localizer) {
  const normalized = String(value || "default").toLowerCase();
  return localizedValue(L, `settings.route.${normalized}`, value || L("settings.route.default"));
}

export function configSourceLabel(value: string | null | undefined, L: Localizer) {
  const normalized = String(value || "generated_default").toLowerCase();
  return localizedValue(L, `settings.configSource.${normalized}`, value || L("settings.configSource.generated_default"));
}

export function roleProfileTone(profile?: RoleModelProviderStatus | null): string {
  if (!profile) return "neutral";
  if (profile.configured) return "ok";
  if (profile.inherit_default) return "neutral";
  return "warn";
}

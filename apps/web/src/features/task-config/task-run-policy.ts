import type {
  ProductResourceOptions,
  ProductResourceSelection,
} from "../../types/product-v3";
import type {
  RuntimeV3CatalogResponse,
  RuntimeV3CatalogEnvironment,
} from "../../types/runtime-v3";

export function resourcePolicyAllows(
  selection: ProductResourceSelection,
  id: string,
): boolean {
  if (selection.mode === "all_installed") return true;
  return selection.mode === "allowlist" && selection.ids.includes(id);
}

export function taskEnvironmentOptions(
  catalog: RuntimeV3CatalogResponse | undefined,
  resourceOptions: ProductResourceOptions | undefined,
): RuntimeV3CatalogEnvironment[] {
  if (!catalog || !resourceOptions) return [];
  return catalog.environments.filter((item) => (
    resourcePolicyAllows(resourceOptions.policy.environment_profiles, item.profile_id)
  ));
}

export function allowedTaskPackIds(
  catalog: RuntimeV3CatalogResponse | undefined,
  resourceOptions: ProductResourceOptions | undefined,
  environmentProfile: string,
): Set<string> {
  if (!catalog || !resourceOptions) return new Set();
  const environment = catalog.environments.find(
    (item) => item.profile_id === environmentProfile,
  );
  const environmentPacks = new Set(environment?.allowed_packs || []);
  return new Set(
    catalog.capability_packs
      .map((pack) => pack.pack_id)
      .filter((packId) => resourcePolicyAllows(
        resourceOptions.policy.capability_packs,
        packId,
      ))
      .filter((packId) => !environmentPacks.size || environmentPacks.has(packId)),
  );
}

export function defaultTaskCapabilityPacks(
  catalog: RuntimeV3CatalogResponse | undefined,
  resourceOptions: ProductResourceOptions | undefined,
  environmentProfile: string,
): string[] {
  const allowed = allowedTaskPackIds(catalog, resourceOptions, environmentProfile);
  const requested = catalog?.default_capability_packs || [];
  const fallbacks = resourceOptions?.default_capability_packs || [];
  return (requested.length ? requested : fallbacks).filter((pack) => allowed.has(pack));
}

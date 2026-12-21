import type { Localizer } from "../../i18n";
import type {
  ResourceCatalogHealth,
  ResourceCatalogItem,
  UnifiedResourceCatalogView,
} from "../../types";

export function healthColor(health: ResourceCatalogHealth): string {
  if (health === "available") return "green";
  if (health === "pending_approval" || health === "degraded") return "gold";
  if (health === "blocked") return "red";
  return "default";
}

export function issueColor(code: string): string {
  if (["blocked", "invalid_config", "validation_blocked", "credentials_missing", "rejected"].includes(code)) {
    return "red";
  }
  if (["disabled", "draft", "pending_approval", "tool_catalog_empty", "no_indexed_chunks"].includes(code)) {
    return "default";
  }
  return "gold";
}

export function catalogItems(catalog: UnifiedResourceCatalogView | undefined): ResourceCatalogItem[] {
  if (!catalog) return [];
  return [...catalog.mcp_connectors, ...catalog.skills, ...catalog.knowledge_collections];
}

export function localizeKnown(L: Localizer, key: string): string {
  const value = L(key);
  return value === key ? L("runtimeV3.status.unknown") : value;
}

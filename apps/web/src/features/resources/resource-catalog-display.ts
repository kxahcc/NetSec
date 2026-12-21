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
  const priority: Record<ResourceCatalogHealth, number> = {
    blocked: 0,
    pending_approval: 1,
    degraded: 2,
    disabled: 3,
    available: 4,
  };
  const groups = [
    catalog.mcp_connectors,
    catalog.knowledge_collections,
    catalog.skills,
  ].map((items) => [...items].sort((left, right) => (
    priority[left.health] - priority[right.health]
    || left.resource_id.localeCompare(right.resource_id)
  )));
  const interleaved: ResourceCatalogItem[] = [];
  const longest = Math.max(0, ...groups.map((items) => items.length));
  for (let index = 0; index < longest; index += 1) {
    for (const group of groups) {
      if (group[index]) interleaved.push(group[index]);
    }
  }
  return interleaved;
}

export function localizeKnown(L: Localizer, key: string): string {
  const value = L(key);
  return value === key ? L("runtimeV3.status.unknown") : value;
}

export function resourceTagLabel(L: Localizer, tag: string): string {
  const normalized = String(tag || "").trim().toLowerCase();
  if (normalized === "builtin") return L("v44.resources.tag.builtin");
  if (normalized === "repository") return L("v44.resources.tag.repository");
  return tag;
}

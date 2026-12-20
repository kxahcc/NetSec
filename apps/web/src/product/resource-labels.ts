import {
  runtimeV3EnvironmentProfileLabel,
  runtimeV3PackLabel,
} from "../components/runtime-v3-format";
import type { Localizer } from "../i18n";

export type ProjectResourceCategory =
  | "capability_packs"
  | "environment_profiles"
  | "skills"
  | "mcp_connectors"
  | "knowledge_collections";

/**
 * Runtime-owned identifiers have bilingual labels. External skill, MCP and
 * knowledge identifiers are source-native names and stay unchanged.
 */
export function projectResourceLabel(
  L: Localizer,
  category: ProjectResourceCategory,
  id: string,
): string {
  if (category === "capability_packs") return runtimeV3PackLabel(L, id);
  if (category === "environment_profiles") return runtimeV3EnvironmentProfileLabel(L, id);
  return id;
}

import type {
  ProductResourcePolicy,
  ProductResourceSelection,
  WorkSessionRecord,
} from "../../types/product-v3";

export function sessionTitle(
  session: WorkSessionRecord,
  L: (key: string) => string,
): string {
  return session.title || session.objective || L("r3.agent.threadTitle");
}

function resourceSelectionSummary(
  selection: ProductResourceSelection,
  L: (key: string) => string,
): string {
  if (selection.mode === "all_installed") return L("r3.projects.resourceAllInstalled");
  if (selection.mode === "none") return L("r3.projects.resourceNone");
  return String(selection.ids.length);
}

export function resourcePolicySummary(
  L: (key: string, params?: Record<string, string | number | boolean>) => string,
  policy: ProductResourcePolicy,
): string {
  return L("r3.agent.confirmResources", {
    packs: resourceSelectionSummary(policy.capability_packs, L),
    environments: resourceSelectionSummary(policy.environment_profiles, L),
    skills: resourceSelectionSummary(policy.skills, L),
    mcp: resourceSelectionSummary(policy.mcp_connectors, L),
    knowledge: resourceSelectionSummary(policy.knowledge_collections, L),
  });
}

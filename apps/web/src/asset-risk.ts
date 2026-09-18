export type AttentionLevel = "low" | "mid" | "high";

type AttentionInput = {
  risk_flags?: string[];
  ownership_confidence?: string;
};

/**
 * Local attention estimate shared by the asset list, graph and analysis panel.
 * The score is a heuristic used only to rank review attention, never a
 * vulnerability verdict.  Low: 0-1, Medium: 2-3, High: >= 4.
 */
export function assetAttentionScore(asset: AttentionInput): number {
  const flags = asset.risk_flags || [];
  let score = 0;
  if (flags.includes("waf")) score += 2;
  if (flags.includes("shared_ip")) score += 2;
  if (flags.includes("third_party_saas")) score += 2;
  if (flags.includes("cdn")) score += 1;
  if (flags.includes("cloud_shared_infra")) score += 1;
  if (flags.includes("wildcard_dns")) score += 1;
  if (flags.includes("direct_ip_scope")) score += 1;
  if (flags.includes("email_delegation_netease")) score += 1;
  if (flags.includes("probe_inconclusive")) score += 1;
  // Only a recorded low-ownership judgement adds caution; "unknown" is the default for every
  // asset (nothing in the platform sets it, see ledger C.57), so counting it added the same
  // point to everything and only shifted the level thresholds.
  if ((asset.ownership_confidence || "") === "low") score += 1;
  return score;
}

export function attentionLevel(score: number): AttentionLevel {
  return score >= 4 ? "high" : score >= 2 ? "mid" : "low";
}

/**
 * One place that decides the colour of a status chip.
 *
 * The asset page used to pick tones inline at every call site, which produced
 * the same concept in different colours (and two tones -- `risk` and `info` --
 * that had no CSS rule at all, so they silently rendered grey).  Every mapping
 * below is intent-based and stable:
 *
 *   ok      verified / healthy / safe
 *   warn    unverified, partially covered, needs attention
 *   danger  high risk, failed, rejected, critical severity
 *   neutral no data, informational, not applicable
 *   info    selection/context counts (never a verdict)
 */

export type StatusTone = "ok" | "warn" | "danger" | "neutral" | "info";

const HIGH_SEVERITIES = new Set(["critical", "high"]);

/** Vulnerability severity: critical/high → danger, medium → warn, low/unknown → neutral. */
export function severityTone(severity: string | null | undefined): StatusTone {
  const value = String(severity || "").trim().toLowerCase();
  if (HIGH_SEVERITIES.has(value)) return "danger";
  if (value === "medium") return "warn";
  return "neutral";
}

/** Attention score (0-5): 4+ danger, 2-3 warn, otherwise ok. */
export function attentionTone(score: number | null | undefined): StatusTone {
  const value = Number(score || 0);
  if (value >= 4) return "danger";
  if (value >= 2) return "warn";
  return "ok";
}

/** Asset lifecycle status. */
export function assetStatusTone(status: string | null | undefined): StatusTone {
  const value = String(status || "").trim().toLowerCase();
  if (value === "approved") return "ok";
  if (value === "rejected") return "danger";
  return "warn";
}

/** Web coverage: measured → ok, still missing → warn, intentionally skipped → neutral. */
export function coverageTone(coverage: string | null | undefined): StatusTone {
  const value = String(coverage || "").trim().toLowerCase();
  if (["live", "covered", "assessed", "ok"].includes(value)) return "ok";
  if (["no_response", "skipped", "none"].includes(value)) return "neutral";
  return "warn";
}

/** Ownership: proven → ok, unproven/unknown → warn (both mean "needs evidence"). */
export function ownershipTone(status: string | null | undefined): StatusTone {
  const value = String(status || "").trim().toLowerCase();
  if (["evidenced", "known", "first_party", "proven"].includes(value)) return "ok";
  return "warn";
}

/** Mapping checkpoint: evidenced → ok, explicitly not evidenced → warn, pending → neutral. */
export function gateTone(status: string | null | undefined): StatusTone {
  const value = String(status || "").trim().toLowerCase();
  if (value === "evidence") return "ok";
  if (value === "skipped") return "warn";
  return "neutral";
}

/** Fingerprint confidence: observation-only → warn, otherwise scale by value. */
export function confidenceTone(hasEvidence: boolean, confidence: number): StatusTone {
  if (!hasEvidence) return "warn";
  return confidence >= 0.8 ? "ok" : "warn";
}

/** Validation-plan priority: high → danger, medium → warn, otherwise neutral. */
export function priorityTone(priority: string | null | undefined): StatusTone {
  const value = String(priority || "").trim().toLowerCase();
  if (value === "high") return "danger";
  if (value === "medium" || value === "mid") return "warn";
  return "neutral";
}

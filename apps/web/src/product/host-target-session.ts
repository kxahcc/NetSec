import type { Localizer } from "../i18n";
import { classLabel, gapLabel, obligationOriginLabel } from "./run-vocabulary";

export function hostTargetGapLabel(value: string, L: Localizer): string {
  return gapLabel(L, value);
}

export function hostTargetObligationLabel(
  claimClass: string,
  claimKind: string,
  L: Localizer,
): string {
  if (claimClass) return classLabel(L, claimClass);
  const kind = String(claimKind || "").trim().toLowerCase();
  if (kind === "finding") return L("ui.claimKind.finding");
  if (kind) return obligationOriginLabel(L, kind);
  return L("ui.openObligations");
}

export function hostTargetRiskModeLabel(value: string, L: Localizer): string {
  const labels: Record<string, string> = {
    safe_mode: "riskMode.safe_mode",
    manual_review: "riskMode.manual_review",
    open_mode: "riskMode.open_mode",
  };
  const key = labels[String(value || "").trim().toLowerCase()];
  return key ? L(key) : value || "-";
}

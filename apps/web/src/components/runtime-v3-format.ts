import type { Localizer } from "../i18n";
import { eventTypeLabel } from "./agent-conversation-labels";

export type RuntimeV3Tone = "success" | "processing" | "warning" | "error" | "default";

export function runtimeV3ToneColor(tone: RuntimeV3Tone): string {
  if (tone === "success") return "green";
  if (tone === "processing") return "blue";
  if (tone === "warning") return "orange";
  if (tone === "error") return "red";
  return "default";
}

export function runtimeV3StatusTone(status: string): RuntimeV3Tone {
  if (status === "succeeded") return "success";
  if (status === "running" || status === "planned") return "processing";
  if (status === "paused" || status === "partial") return "warning";
  if (status === "failed" || status === "cancelled") return "error";
  return "default";
}

export function runtimeV3StatusLabel(L: Localizer, status: string): string {
  return L(`runtimeV3.status.${status || "unknown"}`);
}

export function runtimeV3ReportStatusTone(status: string): RuntimeV3Tone {
  if (status === "final") return "success";
  if (status === "pending") return "processing";
  if (status === "failed") return "error";
  return "default";
}

export function runtimeV3ReportStatusLabel(L: Localizer, status: string): string {
  return L(`runtimeV3.reportStatus.${status || "not_started"}`);
}

export function runtimeV3TaskTypeLabel(L: Localizer, taskType: string): string {
  return L(`runtimeV3.taskType.${taskType || "general"}`);
}

export function runtimeV3RoleLabel(L: Localizer, role: string): string {
  const key = `runtimeV3.role.${role || "unknown"}.label`;
  const label = L(key);
  return label === key ? (role || "").replace(/[_-]+/g, " ") : label;
}

export function runtimeV3RoleDescription(L: Localizer, role: string): string {
  const key = `runtimeV3.role.${role || "unknown"}.description`;
  const description = L(key);
  return description === key ? "" : description;
}

export function runtimeV3EnvironmentKindLabel(L: Localizer, kind: string): string {
  return L(`runtimeV3.environmentKind.${kind || "unknown"}`);
}

export function runtimeV3PackLabel(L: Localizer, packId: string): string {
  const key = `runtimeV3.pack.${packId}`;
  const label = L(key);
  return label === key ? packId.replace(/[-_]+/g, " ") : label;
}

export function runtimeV3ObservationKindLabel(L: Localizer, kind: string): string {
  const key = `runtimeV3.observationKind.${kind}`;
  const label = L(key);
  return label === key ? kind.replace(/[._-]+/g, " ") : label;
}

export function runtimeV3ObservationStatusLabel(L: Localizer, status: string): string {
  const key = `runtimeV3.observationStatus.${status}`;
  const label = L(key);
  return label === key ? status.replace(/[._-]+/g, " ") : label;
}

export function runtimeV3ObservationTrustLabel(L: Localizer, trust: string): string {
  const key = `runtimeV3.trust.${trust || "unknown"}`;
  const label = L(key);
  return label === key ? (trust || L("runtimeV3.run.notAvailable")).replace(/[._-]+/g, " ") : label;
}

/**
 * Platform observations carry fixed diagnostic sentences (for example the
 * baseline-before-mutation gate). Localize those through their canonical kind
 * instead of showing an English platform sentence in a Chinese console.
 * Target/tool observations and model-authored verdicts keep their observed
 * content unchanged.
 */
export function runtimeV3ObservationSummary(
  L: Localizer,
  kind: string,
  trustLevel: string,
  summary: string,
): string {
  const text = String(summary || "").trim();
  if (!text || trustLevel !== "platform") return text;
  const key = `runtimeV3.observationSummary.${kind || "unknown"}`;
  const localized = L(key);
  return localized === key ? text : localized;
}

export function runtimeV3EventLabel(L: Localizer, eventType: string): string {
  const normalized = String(eventType || "unknown").replace(/\./g, "_");
  const key = `runtimeV3.event.${normalized}`;
  const label = L(key);
  return label === key ? eventTypeLabel(eventType, L) : label;
}

export function runtimeV3ApprovalTone(status: string): RuntimeV3Tone {
  if (status === "approved") return "success";
  if (status === "pending") return "warning";
  if (status === "rejected" || status === "expired") return "error";
  return "default";
}

export function runtimeV3ApprovalStatusLabel(L: Localizer, status: string): string {
  return L(`runtimeV3.approvalStatus.${status || "not_required"}`);
}

export function runtimeV3EvaluatorTone(status: string): RuntimeV3Tone {
  if (status === "accepted") return "success";
  if (status === "pending") return "processing";
  if (status === "rejected" || status === "unreachable") return "error";
  if (status === "unknown") return "warning";
  return "default";
}

export function runtimeV3EvaluatorStatusLabel(L: Localizer, status: string): string {
  return L(`runtimeV3.evaluatorStatus.${status || "unknown"}`);
}

export function runtimeV3CachePercent(
  promptTokens: number,
  cachedTokens: number,
  reportedRate?: number,
): number {
  if (promptTokens > 0) return Math.round((cachedTokens / promptTokens) * 1000) / 10;
  return Math.round(Number(reportedRate || 0) * 1000) / 10;
}

export function formatRuntimeV3Bytes(size: number): string {
  const value = Math.max(0, Number(size || 0));
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatRuntimeV3Cost(value: number): string {
  const cost = Math.max(0, Number(value || 0));
  return `$${cost.toFixed(cost < 0.01 ? 6 : 4)}`;
}

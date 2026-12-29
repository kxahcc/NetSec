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
  if (status === "succeeded" || status === "completed") return "success";
  if (status === "running" || status === "planned") return "processing";
  if (status === "paused" || status === "partial") return "warning";
  if (status === "failed" || status === "cancelled") return "error";
  return "default";
}

export function runtimeV3StatusLabel(L: Localizer, status: string): string {
  const normalized = String(status || "unknown").trim().toLowerCase();
  const key = `runtimeV3.status.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.status.unknown") : label;
}

export function runtimeV3ReportStatusTone(status: string): RuntimeV3Tone {
  if (status === "final") return "success";
  if (status === "pending") return "processing";
  if (status === "failed") return "error";
  return "default";
}

export function runtimeV3ReportStatusLabel(L: Localizer, status: string): string {
  const normalized = String(status || "not_started").trim().toLowerCase();
  const key = `runtimeV3.reportStatus.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.reportStatus.unknown") : label;
}

export function runtimeV3TaskTypeLabel(L: Localizer, taskType: string): string {
  const normalized = String(taskType || "general").trim().toLowerCase();
  const key = `runtimeV3.taskType.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.taskType.unknown", { taskType: normalized }) : label;
}

export function runtimeV3DeliveryModeLabel(L: Localizer, mode: string | null | undefined): string {
  const normalized = String(mode || "report").trim() || "report";
  const key = `r3.professional.delivery.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.option.unknown", { value: normalized }) : label;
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

export function runtimeV3EnvironmentProfileLabel(
  L: Localizer,
  profile: string,
): string {
  const raw = String(profile || "").trim();
  if (!raw) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.environmentProfile.${raw}`;
  const label = L(key);
  return label === key ? L("runtimeV3.environmentProfile.unknown", { profile: raw }) : label;
}

export function runtimeV3ReasoningEffortLabel(
  L: Localizer,
  effort: string | null | undefined,
): string {
  const raw = String(effort || "").trim().toLowerCase();
  if (!raw) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.reasoningEffort.${raw}`;
  const label = L(key);
  return label === key ? L("runtimeV3.reasoningEffort.unknown", { value: raw }) : label;
}

export function runtimeV3ConfigurationSourceLabel(
  L: Localizer,
  source: string | null | undefined,
): string {
  const raw = String(source || "").trim().toLowerCase();
  if (!raw) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.configSource.${raw}`;
  const label = L(key);
  return label === key ? raw : label;
}

export function runtimeV3TerminalReasonLabel(
  L: Localizer,
  reason: string | null | undefined,
): string {
  const token = String(reason || "").trim().toLowerCase().replace(/[.\s-]+/g, "_");
  if (!token) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.terminal.${token}`;
  const label = L(key);
  return label === key ? L("runtimeV3.terminal.unknown", { value: token }) : label;
}

export function runtimeV3PackLabel(L: Localizer, packId: string): string {
  const key = `runtimeV3.pack.${packId}`;
  const label = L(key);
  return label === key ? packId.replace(/[-_]+/g, " ") : label;
}

export function runtimeV3AssetTypeLabel(L: Localizer, assetType: string): string {
  const normalized = String(assetType || "").trim();
  if (!normalized) return L("runtimeV3.run.notAvailable");
  const key = `r4.asset.type.${normalized}`;
  const label = L(key);
  return label === key ? normalized.replace(/[_-]+/g, " ") : label;
}

export function runtimeV3CapabilityLabel(L: Localizer, capabilityId: string): string {
  const normalized = String(capabilityId || "").trim();
  if (!normalized) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.capability.${normalized}`;
  const label = L(key);
  if (label !== key) return label;
  const observationKey = `runtimeV3.observationKind.${normalized}`;
  const observationLabel = L(observationKey);
  if (observationLabel !== observationKey) return observationLabel;
  return normalized;
}

export function runtimeV3ProviderLabel(L: Localizer, providerId: string): string {
  const normalized = String(providerId || "").trim();
  if (!normalized) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.provider.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.provider.unknown") : label;
}

export function runtimeV3RequirementLabel(L: Localizer, value: string): string {
  const raw = String(value || "").trim();
  if (!raw) return L("runtimeV3.run.notAvailable");
  for (const category of ["skills", "mcp_connectors", "knowledge_collections"] as const) {
    const prefix = `${category}:`;
    if (raw.startsWith(prefix)) {
      return L(`runtimeV3.requirement.${category}`, { id: raw.slice(prefix.length) });
    }
  }
  const capabilityKey = `runtimeV3.capability.${raw}`;
  const capability = L(capabilityKey);
  if (capability !== capabilityKey) return capability;
  const providerKey = `runtimeV3.provider.${raw}`;
  const provider = L(providerKey);
  if (provider !== providerKey) return provider;
  const packKey = `runtimeV3.pack.${raw}`;
  const pack = L(packKey);
  if (pack !== packKey) return pack;
  return L("runtimeV3.requirement.unknown");
}

export function runtimeV3AssessmentTemplateLabel(L: Localizer, templateId: string): string {
  const raw = String(templateId || "").trim();
  if (!raw) return L("runtimeV3.assessmentTemplate.unknown");
  const key = `runtimeV3.assessmentTemplate.${raw}`;
  const label = L(key);
  return label === key ? L("runtimeV3.assessmentTemplate.unknown") : label;
}

export function runtimeV3StructuredFieldLabel(L: Localizer, field: string): string {
  const normalized = String(field || "").trim();
  if (!normalized) return L("runtimeV3.field.unknown");
  const key = `runtimeV3.field.${normalized}`;
  const label = L(key);
  if (label !== key) return label;
  const observationKey = `runtimeV3.observationKind.${normalized}`;
  const observationLabel = L(observationKey);
  return observationLabel === observationKey
    ? normalized.replace(/[_.-]+/g, " ")
    : observationLabel;
}

export function runtimeV3CoverageSurfaceLabel(
  L: Localizer,
  surface: string | null | undefined,
): string {
  const normalized = String(surface || "").trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (!normalized) return L("v43.reports.surface.unknown");
  const key = `v43.reports.surface.${normalized}`;
  const label = L(key);
  return label === key ? normalized.replace(/_+/g, " ") : label;
}

export function runtimeV3ObservationKindLabel(L: Localizer, kind: string): string {
  const normalized = String(kind || "").trim();
  if (!normalized) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.observationKind.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.observationKind.unknown", { kind: normalized }) : label;
}

export function runtimeV3ActionKindLabel(L: Localizer, actionKind: string): string {
  const normalized = String(actionKind || "").trim().replace(/\./g, "_");
  if (!normalized) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.action.${normalized}`;
  const label = L(key);
  return label === key ? runtimeV3EventLabel(L, actionKind) : label;
}

export function runtimeV3ActionStatusLabel(L: Localizer, status: string): string {
  const normalized = String(status || "").trim().toLowerCase();
  if (!normalized) return L("runtimeV3.actionStatus.unknown");
  const key = `runtimeV3.actionStatus.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.actionStatus.unknown") : label;
}

export function runtimeV3PresetLabel(L: Localizer, presetId: string | null | undefined): string {
  const raw = String(presetId || "").trim();
  if (!raw) return L("runtimeV3.run.notAvailable");
  const key = `r3.professional.preset.${raw}`;
  const label = L(key);
  return label === key ? L("runtimeV3.preset.unknown", { preset: raw }) : label;
}

export function runtimeV3OptionalPresetLabel(
  L: Localizer,
  presetId: string | null | undefined,
): string {
  const raw = String(presetId || "").trim();
  if (!raw) return "";
  const key = `r3.professional.preset.${raw}`;
  const label = L(key);
  return label === key ? "" : label;
}

export function runtimeV3UserTarget(L: Localizer, target: string | null | undefined): string {
  const raw = String(target || "").trim();
  if (!raw) return L("runtimeV3.run.notAvailable");
  const lowered = raw.toLowerCase();
  if (lowered.startsWith("workspace://") || lowered.includes("runtime-v3-workspaces")) {
    return L("runtimeV3.run.workspaceTarget");
  }
  if (lowered === "official_evaluator") {
    return L("v43.reports.delivery.official");
  }
  return raw;
}

export function runtimeV3RiskLabel(L: Localizer, risk: string | null | undefined): string {
  const normalized = String(risk || "").trim().toLowerCase();
  if (!normalized) return L("settings.tools.risk.unknown");
  const key = `settings.tools.risk.${normalized}`;
  const label = L(key);
  return label === key ? L("settings.tools.risk.unknown") : label;
}

export function runtimeV3TargetContextLabel(L: Localizer, value: string | null | undefined): string {
  const raw = String(value || "").trim();
  if (!raw) return L("runtimeV3.run.notAvailable");
  const key = `r3.professional.targetContext.${raw}`;
  const label = L(key);
  return label === key ? L("runtimeV3.option.unknown", { value: raw }) : label;
}

export function runtimeV3ContinuityModeLabel(L: Localizer, value: string | null | undefined): string {
  const raw = String(value || "").trim();
  if (!raw) return L("runtimeV3.run.notAvailable");
  const key = `r3.professional.continuity.${raw}`;
  const label = L(key);
  return label === key ? L("runtimeV3.option.unknown", { value: raw }) : label;
}

export function runtimeV3VerdictStatusLabel(L: Localizer, status: string): string {
  const normalized = String(status || "").trim().toLowerCase();
  if (!normalized) return L("runtimeV3.verdictStatus.unknown", { status: L("runtimeV3.run.notAvailable") });
  const key = `runtimeV3.verdictStatus.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.verdictStatus.unknown", { status: normalized }) : label;
}

export function runtimeV3ObservationStatusLabel(L: Localizer, status: string): string {
  const normalized = String(status || "").trim();
  if (!normalized) return L("runtimeV3.observationStatus.unknown", { status: L("runtimeV3.run.notAvailable") });
  const key = `runtimeV3.observationStatus.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.observationStatus.unknown", { status: normalized }) : label;
}

export function runtimeV3ObservationStatusTone(status: string): "success" | "warning" | "error" | undefined {
  const normalized = String(status || "").trim().toLowerCase();
  if (normalized === "ok" || normalized === "completed") return "success";
  if (normalized === "error" || normalized === "blocked") return "error";
  if (normalized === "partial" || normalized === "pending" || normalized === "unknown") return "warning";
  return undefined;
}

const MEDIA_TYPE_LABEL_KEYS: Record<string, string> = {
  json: "runtimeV3.mediaType.json",
  "application/json": "runtimeV3.mediaType.json",
  "application/problem+json": "runtimeV3.mediaType.json",
  "application/ld+json": "runtimeV3.mediaType.json",
  text: "runtimeV3.mediaType.plain",
  "text/plain": "runtimeV3.mediaType.plain",
  markdown: "runtimeV3.mediaType.markdown",
  "text/markdown": "runtimeV3.mediaType.markdown",
  "text/x-markdown": "runtimeV3.mediaType.markdown",
  csv: "runtimeV3.mediaType.csv",
  "text/csv": "runtimeV3.mediaType.csv",
  html: "runtimeV3.mediaType.html",
  "text/html": "runtimeV3.mediaType.html",
  "application/xhtml+xml": "runtimeV3.mediaType.html",
  xml: "runtimeV3.mediaType.xml",
  "application/xml": "runtimeV3.mediaType.xml",
  "text/xml": "runtimeV3.mediaType.xml",
  binary: "runtimeV3.mediaType.binary",
  "application/octet-stream": "runtimeV3.mediaType.binary",
  "application/pdf": "runtimeV3.mediaType.pdf",
  "image/png": "runtimeV3.mediaType.png",
  "image/jpeg": "runtimeV3.mediaType.jpeg",
  "application/zip": "runtimeV3.mediaType.archive",
  "application/gzip": "runtimeV3.mediaType.archive",
  "application/x-gzip": "runtimeV3.mediaType.archive",
  "application/x-tar": "runtimeV3.mediaType.archive",
  "application/x-7z-compressed": "runtimeV3.mediaType.archive",
  "application/vnd.rar": "runtimeV3.mediaType.archive",
};

export function runtimeV3MediaTypeLabel(L: Localizer, mediaType: string | null | undefined): string {
  const raw = String(mediaType || "").trim().toLowerCase();
  if (!raw) return L("runtimeV3.mediaType.unknown");
  const base = raw.split(";", 1)[0].trim();
  const key = MEDIA_TYPE_LABEL_KEYS[base];
  return key ? L(key) : L("runtimeV3.mediaType.other", { media: base });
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
  const normalized = String(status || "not_required").trim().toLowerCase();
  const key = `runtimeV3.approvalStatus.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.status.unknown") : label;
}

export function runtimeV3EvaluatorTone(status: string): RuntimeV3Tone {
  if (status === "accepted") return "success";
  if (status === "pending") return "processing";
  if (status === "rejected" || status === "unreachable") return "error";
  if (status === "unknown") return "warning";
  return "default";
}

export function runtimeV3EvaluatorStatusLabel(L: Localizer, status: string): string {
  const normalized = String(status || "unknown").trim().toLowerCase();
  const key = `runtimeV3.evaluatorStatus.${normalized}`;
  const label = L(key);
  return label === key ? L("runtimeV3.evaluatorStatus.unknown") : label;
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

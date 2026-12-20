import type { Localizer, Locale } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type {
  AssessmentTemplateView,
  AssessmentWorkItemView,
  ProductTriggerRuleView,
  TriggerConditionKind,
  TriggerDispatchStatus,
} from "../../types/product-v3";

const ERROR_KEYS: Record<string, string> = {
  confirmation_required: "r4.trigger.error.confirmation_required",
  daily_limit_exceeded: "r4.trigger.error.daily_limit_exceeded",
  total_limit_exceeded: "r4.trigger.error.total_limit_exceeded",
  budget_exhausted: "r4.trigger.error.budget_exhausted",
  cooldown_active: "r4.trigger.error.cooldown_active",
  rule_disabled: "r4.trigger.error.rule_disabled",
  rule_missing: "r4.trigger.error.rule_missing",
  work_item_unavailable: "r4.trigger.error.work_item_unavailable",
  admission_blocked: "r4.trigger.error.admission_blocked",
  target_locked: "r4.trigger.error.target_locked",
  write_capable_automatic_trigger_blocked:
    "r4.trigger.error.write_capable_automatic_trigger_blocked",
  launch_failed: "r4.trigger.error.launch_failed",
  run_partial: "r4.trigger.error.run_partial",
  cancelled: "r4.trigger.error.cancelled",
  run_missing: "r4.trigger.error.run_missing",
};

export const TRIGGER_STATUS_TONE: Record<TriggerDispatchStatus, string> = {
  queued: "blue",
  blocked: "gold",
  leased: "processing",
  running: "cyan",
  succeeded: "green",
  failed: "red",
  cancelled: "default",
  expired: "default",
};

export function triggerConditionLabel(
  L: Localizer,
  kind: TriggerConditionKind,
): string {
  return L(`r4.trigger.condition.${kind}`);
}

export function triggerStatusLabel(
  L: Localizer,
  status: TriggerDispatchStatus,
): string {
  return L(`r4.trigger.status.${status}`);
}

export function triggerErrorLabel(L: Localizer, code: string): string {
  if (!code) return "";
  const key = ERROR_KEYS[code];
  return key ? L(key) : L("r4.trigger.error.unknown");
}

export function triggerBlockedScopeLabel(L: Localizer, scope: string): string {
  if (!scope) return "";
  const key = `r4.admission.scope.${scope}`;
  const value = L(key);
  return value === key ? L("r4.trigger.error.unknown") : value;
}

export function formatTriggerDate(
  value: string | null | undefined,
  locale: Locale,
): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return new Intl.DateTimeFormat(locale === "zh-CN" ? "zh-CN" : "en-US", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatTriggerInterval(
  L: Localizer,
  seconds: number,
): string {
  if (seconds >= 3600 && seconds % 3600 === 0) {
    return L("r4.trigger.everyHours", { hours: seconds / 3600 });
  }
  if (seconds >= 60 && seconds % 60 === 0) {
    return L("r4.trigger.everyMinutes", { minutes: seconds / 60 });
  }
  return L("r4.trigger.everySeconds", { seconds });
}

export function triggerTargetLabel(
  L: Localizer,
  rule: ProductTriggerRuleView,
  workItems: AssessmentWorkItemView[],
  templates: AssessmentTemplateView[],
): string {
  if (rule.rule.work_item_id) {
    const item = workItems.find(
      (candidate) => candidate.item.work_item_id === rule.rule.work_item_id,
    );
    return item?.item.title || L("r4.trigger.targetUnavailable");
  }
  if (rule.rule.template_id) {
    const template = templates.find(
      (candidate) => candidate.template_id === rule.rule.template_id,
    );
    return template ? L(template.title_key) : L("r4.trigger.targetUnavailable");
  }
  return L("r4.trigger.targetUnavailable");
}

export function isReadOnlyVerificationMode(mode: string | undefined | null): boolean {
  return mode === "report" || mode === "trace";
}

const RAW_ERROR_KEYS: Array<[string, string]> = [
  ["report or trace delivery", "r4.trigger.error.write_capable_automatic_trigger_blocked"],
  ["enable the trigger rule before enqueueing", "r4.trigger.error.rule_disabled"],
  ["archived trigger rule", "r4.trigger.error.rule_disabled"],
  ["template trigger requires metadata.work_item_title", "r4.trigger.templateNeedsTitle"],
  ["trigger template is not ready", "r4.trigger.error.work_item_unavailable"],
  ["trigger max_runs_per_day limit", "r4.trigger.error.daily_limit_exceeded"],
  ["trigger max_total_runs limit", "r4.trigger.error.total_limit_exceeded"],
  ["token budget", "r4.trigger.error.budget_exhausted"],
  ["cooldown", "r4.trigger.error.cooldown_active"],
];

export function triggerActionErrorMessage(
  L: Localizer,
  error: unknown,
  fallbackKey: string,
): string {
  const raw = error instanceof Error ? error.message : String(error || "");
  const normalized = raw.toLowerCase();
  const matched = RAW_ERROR_KEYS.find(([pattern]) => normalized.includes(pattern));
  if (matched) return L(matched[1]);
  if (
    normalized.includes("fetch") ||
    normalized.includes("network") ||
    normalized.includes("timeout") ||
    normalized.includes("abort")
  ) {
    return userFacingErrorMessage(error, L);
  }
  return L(fallbackKey);
}

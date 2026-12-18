export function compact(value: unknown, maxLength = 120): string {
  const text = String(value ?? "-");
  return text.length > maxLength ? `${text.slice(0, maxLength - 3)}...` : text;
}

export function actionStatusTone(status?: string): string {
  if (status === "ready_for_retry" || status === "completed") return "ok";
  if (status === "awaiting_user") return "warn";
  if (status === "rejected") return "danger";
  return "neutral";
}

export function runtimeTaskTone(status?: string): string {
  if (status === "running" || status === "waiting_worker") return "running";
  if (status === "completed" || status === "succeeded" || status === "ready") return "ok";
  if (
    status === "waiting_user" ||
    status === "planned" ||
    status === "partial" ||
    status === "paused" ||
    status === "deferred" ||
    status === "blocked"
  ) return "warn";
  if (status === "failed" || status === "cancelled") return "danger";
  return "neutral";
}

export function runtimeDecisionTone(severity?: string): string {
  if (severity === "ok") return "ok";
  if (severity === "idle") return "neutral";
  if (severity === "review" || severity === "action_required") return "warn";
  if (severity === "blocked") return "danger";
  return "neutral";
}

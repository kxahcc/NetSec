import type { EngagementSummary, Mission } from "../types";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export type ProjectStatus =
  | "cancelled"
  | "waiting_user"
  | "running"
  | "paused"
  | "budget_exhausted"
  | "failed"
  | "completed"
  | "not_started";

/**
 * What state a project is in, for the operator.
 *
 * A project has two sources of truth and they answer different questions, so they are
 * combined in a fixed order instead of being mixed:
 *
 * * the project's own lifecycle decision (cancel/restore), which the operator made about
 *   the whole engagement and which alone may report "cancelled";
 * * otherwise the state of its conversations, aggregated so that anything still needing
 *   the operator outranks anything merely in flight.
 *
 * Host-run counters deliberately play no part.  They describe one run inside one
 * conversation, and reading them as the project's state made the project badge say
 * "cancelled" while the project's own button still offered to cancel it -- the same
 * question answered twice, differently.
 */
export function projectStatus(
  missions: Mission[],
  engagement?: Pick<EngagementSummary, "cancelled"> | null,
): ProjectStatus {
  if (engagement?.cancelled) return "cancelled";
  if (missions.some((mission) => mission.status === "waiting_user")) return "waiting_user";
  if (missions.some((mission) => mission.status === "running")) return "running";
  if (missions.some((mission) => mission.status === "paused")) return "paused";
  if (missions.some((mission) => mission.status === "budget_exhausted")) return "budget_exhausted";
  if (missions.some((mission) => mission.status === "failed")) return "failed";
  if (missions.some((mission) => mission.status === "cancelled")) return "cancelled";
  if (missions.length && missions.every((mission) => mission.status === "completed")) {
    return "completed";
  }
  return "not_started";
}

export function projectStatusLabel(status: ProjectStatus, L: Localizer): string {
  if (status === "completed") return L("generated.completed");
  if (status === "waiting_user") return L("generated.needsReview.a45e4822");
  if (status === "running") return L("generated.running");
  if (status === "paused") return L("settings.status.paused");
  if (status === "budget_exhausted") return L("generated.budgetExhausted");
  if (status === "failed") return L("generated.failed");
  if (status === "cancelled") return L("generated.cancelled");
  return L("settings.status.not_started");
}

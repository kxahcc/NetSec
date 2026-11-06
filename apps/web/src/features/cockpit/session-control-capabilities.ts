import type { AgentRuntimeSession, AgentRuntimeTask } from "../../types";

export type SessionControlCapabilities = {
  canPause: boolean;
  canContinue: boolean;
  canFork: boolean;
};

export function getSessionControlCapabilities(
  session: AgentRuntimeSession | null,
  operationIds: Iterable<string> = [],
): SessionControlCapabilities {
  if (!session) {
    return { canPause: false, canContinue: false, canFork: false };
  }
  const operations = new Set(operationIds);
  const hasAuthoritativeOperations = operations.size > 0;
  const status = session.status === "waiting_user" ? "paused" : session.status;
  return {
    canPause: operations.has("pause_session") || (!hasAuthoritativeOperations && status === "active"),
    canContinue: operations.has("continue_session") || (!hasAuthoritativeOperations && status === "paused"),
    canFork:
      operations.has("fork_session") ||
      (!hasAuthoritativeOperations && !["failed"].includes(status)),
  };
}

export function hasLiveTaskExecution(
  task: AgentRuntimeTask | null,
  cockpitHasActiveLease = false,
): boolean {
  if (!task) return false;
  const hasActiveLease = cockpitHasActiveLease || task.lease?.status === "active";
  return Boolean(hasActiveLease && ["leased", "running"].includes(task.status));
}

/**
 * Convert runtime/session internals into the state a product user expects.
 *
 * A session remains `active` between operator turns and a derived supervisor
 * root may remain `running` without owning a worker lease.  Neither means a
 * tool or model call is currently executing.  All product surfaces use this
 * projection so Cockpit, Task Center and the composer cannot disagree.
 *
 * `missionStatus` is the aggregate Mission state and is the product authority
 * for paused/terminal states. A supervisor/root session legitimately stays
 * `active` while its Mission is paused or while a sibling branch is still
 * running, so the raw session status alone is not sufficient for the
 * user-visible conversation state.
 */
export function getSessionDisplayStatus({
  session,
  task,
  waitingForUser = false,
  cockpitHasActiveLease = false,
  missionStatus = "",
  authoritativeStatus = "",
}: {
  session: AgentRuntimeSession | null;
  task: AgentRuntimeTask | null;
  waitingForUser?: boolean;
  cockpitHasActiveLease?: boolean;
  missionStatus?: string;
  authoritativeStatus?: string;
}): string {
  if (authoritativeStatus) return authoritativeStatus;
  // A terminal Mission is the strongest signal for the conversation the
  // operator opened: the ASM mission of a project is `completed` even while a
  // sibling Host run of the same project is paused, and the shared supervisor
  // session carries that pause. Mission terminal state therefore wins before
  // any session/task pause projection.
  if (["completed", "budget_exhausted", "failed", "cancelled", "canceled"].includes(missionStatus)) {
    return missionStatus;
  }
  if (waitingForUser) return "waiting_user";

  const sessionStatus = session?.status || "";
  if (["paused", "budget_exhausted", "failed", "cancelled", "canceled"].includes(sessionStatus)) {
    return sessionStatus;
  }

  const taskStatus = task?.status || "";
  if (["waiting_user", "awaiting_user", "blocked", "deferred", "completed", "budget_exhausted", "failed", "cancelled", "canceled"].includes(taskStatus)) {
    return taskStatus;
  }
  if (hasLiveTaskExecution(task, cockpitHasActiveLease)) return "running";

  // A paused/terminal Mission must win over an idle supervisor/root session
  // that otherwise projects as "ready".
  if (["paused", "waiting_user"].includes(missionStatus)) {
    return missionStatus;
  }
  // A running Mission with an idle root session still reads "running".
  if (missionStatus === "running") return "running";

  if (["ready", "queued", "leased", "running", "active"].includes(taskStatus) || sessionStatus === "active") {
    return "ready";
  }
  if (sessionStatus === "completed") return "completed";
  return taskStatus || sessionStatus;
}

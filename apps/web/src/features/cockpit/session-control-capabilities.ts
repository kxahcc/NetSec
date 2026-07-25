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
 */
export function getSessionDisplayStatus({
  session,
  task,
  waitingForUser = false,
  cockpitHasActiveLease = false,
}: {
  session: AgentRuntimeSession | null;
  task: AgentRuntimeTask | null;
  waitingForUser?: boolean;
  cockpitHasActiveLease?: boolean;
}): string {
  if (waitingForUser) return "waiting_user";

  const sessionStatus = session?.status || "";
  if (["paused", "failed", "cancelled", "canceled"].includes(sessionStatus)) {
    return sessionStatus;
  }

  const taskStatus = task?.status || "";
  if (["waiting_user", "awaiting_user", "blocked", "deferred", "completed", "failed", "cancelled", "canceled"].includes(taskStatus)) {
    return taskStatus;
  }
  if (hasLiveTaskExecution(task, cockpitHasActiveLease)) return "running";
  if (["ready", "queued", "leased", "running", "active"].includes(taskStatus) || sessionStatus === "active") {
    return "ready";
  }
  if (sessionStatus === "completed") return "completed";
  return taskStatus || sessionStatus;
}

import { Badge } from "./ui";
import { useI18n } from "../i18n";
import { compact, runtimeDecisionTone, runtimeTaskTone } from "../ui-format";
import { nextActionLabel } from "./agent-conversation-labels";
import type { AgentRuntimeDispatchDecision } from "../types";

export function RuntimeDecisionCard({
  decision,
  compactMode = false,
}: {
  decision?: AgentRuntimeDispatchDecision | null;
  compactMode?: boolean;
}) {
  const { locale, t, L } = useI18n();
  if (!decision) {
    return null;
  }
  const categories = [
    ...decision.blocker_categories.slice(0, 3),
    ...decision.deferred_lanes.slice(0, 2),
    ...decision.missing_required_tool_ids.slice(0, 2).map((tool) => `missing:${tool}`),
  ];
  return (
    <div className="callout">
      <div className="worker-report-head">
        <strong>{t("runtime.decision")}</strong>
        <div className="summary-strip">
          <Badge tone={runtimeDecisionTone(decision.severity)}>{severityLabel(decision.severity, L)}</Badge>
          <span>{t("runtime.problem", { count: decision.problem_count })}</span>
          <span>{t("runtime.retry", { count: decision.auto_retry_candidate_count })}</span>
          {decision.requires_user_attention ? <Badge tone="warn">{t("runtime.needsReview")}</Badge> : null}
        </div>
      </div>
      <p className="muted">{compact(nextActionLabel(decision.summary, L), compactMode ? 180 : 260)}</p>
      {decision.next_action ? (
        <p className="warning-box">{compact(nextActionLabel(decision.next_action, L), compactMode ? 180 : 260)}</p>
      ) : null}
      {categories.length ? (
        <div className="summary-strip">
          {categories.map((category) => (
            <Badge key={category} tone="warn">
              {decisionCategoryLabel(category, L)}
            </Badge>
          ))}
        </div>
      ) : null}
      {!compactMode && decision.task_cues.length ? (
        <ul className="compact-list">
          {decision.task_cues.slice(0, 3).map((cue, index) => (
            <li key={`${String(cue.task_id || "cue")}-${index}`}>
              <strong>{workerKindLabel(String(cue.worker_kind || cue.task_id || "worker"), L)}</strong>{" "}
              <Badge tone={runtimeTaskTone(String(cue.status || ""))}>{statusLabel(String(cue.status || "unknown"), L)}</Badge>{" "}
              {cue.action_type ? <Badge tone="ready">{actionTypeLabel(String(cue.action_type), L)}</Badge> : null}
              <br />
              <span className="muted">
                {compact(nextActionLabel(String(cue.next_action || cue.summary || ""), L), 180)}
              </span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function decisionCategoryLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  if (value.startsWith("missing:")) {
    return `${L("generated.missingTool")} ${compact(value.slice("missing:".length), 24)}`;
  }
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    waiting_user: "generated.waitingForOperator.bc4cf476",
    dependency_missing: "generated.dependencyMissing",
    evidence_insufficient: "generated.evidenceInsufficient",
    retry_candidate: "generated.retryCandidate",
    blocked: "generated.blocked.7beb71d1",
  };
  const label = labels[normalized];
  return label ? L(label) : compact(value.replace(/_/g, " "), 36);
}

function severityLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    ok: "generated.ok",
    info: "generated.info",
    warning: "generated.warning.55f123ba",
    warn: "generated.warn.072e91c3",
    blocked: "generated.blocked.7beb71d1",
    error: "generated.error.59e3e18f",
  };
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

function statusLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    planned: "generated.planned.ce62d42c",
    ready: "generated.ready.a30bca2a",
    running: "generated.running.145ef09c",
    waiting_user: "generated.waitingUser",
    blocked: "generated.blocked.7beb71d1",
    completed: "generated.completed.2bd9e31b",
    failed: "generated.failed.a15f8ba3",
    paused: "generated.paused.55c26b97",
    unknown: "generated.unknown",
  };
  const label = labels[normalized];
  return label ? L(label) : normalized.replace(/_/g, " ");
}

function workerKindLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    supervisor: "generated.supervisor",
    web_asset_intelligence: "generated.webAssetAgent",
    host_pentest: "generated.hostPentestAgent",
    knowledge: "generated.knowledgeAgent",
    skill_distiller: "generated.skillDistiller",
    skill_reviewer: "generated.skillReviewer",
    evidence_judge: "generated.evidenceJudge.0c120744",
  };
  const label = labels[normalized];
  return label ? L(label) : compact(value.replace(/_/g, " "), 38);
}

function actionTypeLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    approve: "generated.approve.b96f0dc7",
    reject: "generated.reject",
    retry: "generated.retry",
    resume: "generated.resume",
    fork: "generated.fork",
    inspect: "generated.inspect.62c826a6",
  };
  const label = labels[normalized];
  return label ? L(label) : compact(value.replace(/_/g, " "), 38);
}

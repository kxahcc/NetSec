import { Badge } from "./ui";
import { useI18n } from "../i18n";
import { compact, runtimeDecisionTone, runtimeTaskTone } from "../ui-format";
import type { AgentRuntimeDispatchDecision } from "../types";

export function RuntimeDecisionCard({
  decision,
  compactMode = false,
}: {
  decision?: AgentRuntimeDispatchDecision | null;
  compactMode?: boolean;
}) {
  const { locale, t } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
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
      <p className="muted">{compact(decision.summary, compactMode ? 180 : 260)}</p>
      {decision.next_action ? <p className="warning-box">{compact(decision.next_action, compactMode ? 180 : 260)}</p> : null}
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
              <span className="muted">{compact(cue.next_action || cue.summary || "", 180)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function decisionCategoryLabel(value: string, L: (zh: string, en: string) => string): string {
  if (value.startsWith("missing:")) {
    return `${L("缺失工具", "missing tool")} ${compact(value.slice("missing:".length), 24)}`;
  }
  const normalized = value.toLowerCase();
  const labels: Record<string, [string, string]> = {
    waiting_user: ["等待用户确认", "waiting for operator"],
    dependency_missing: ["依赖缺失", "dependency missing"],
    evidence_insufficient: ["证据不足", "evidence insufficient"],
    retry_candidate: ["可自动重试", "retry candidate"],
    blocked: ["阻塞", "blocked"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : compact(value.replace(/_/g, " "), 36);
}

function severityLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, [string, string]> = {
    ok: ["正常", "ok"],
    info: ["提示", "info"],
    warning: ["需关注", "warning"],
    warn: ["需关注", "warn"],
    blocked: ["阻塞", "blocked"],
    error: ["错误", "error"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function statusLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, [string, string]> = {
    planned: ["已规划", "planned"],
    ready: ["就绪", "ready"],
    running: ["运行中", "running"],
    waiting_user: ["等待用户", "waiting user"],
    blocked: ["阻塞", "blocked"],
    completed: ["已完成", "completed"],
    failed: ["失败", "failed"],
    paused: ["已暂停", "paused"],
    unknown: ["未知", "unknown"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function workerKindLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, [string, string]> = {
    supervisor: ["Supervisor", "Supervisor"],
    web_asset_intelligence: ["Web Asset Agent", "Web Asset Agent"],
    host_pentest: ["Host Pentest Agent", "Host Pentest Agent"],
    knowledge: ["Knowledge Agent", "Knowledge Agent"],
    skill_distiller: ["Skill Distiller", "Skill Distiller"],
    evidence_judge: ["Evidence Judge", "Evidence Judge"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : compact(value.replace(/_/g, " "), 38);
}

function actionTypeLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, [string, string]> = {
    approve: ["批准", "approve"],
    reject: ["拒绝", "reject"],
    retry: ["重试", "retry"],
    resume: ["恢复", "resume"],
    fork: ["分叉", "fork"],
    inspect: ["检查", "inspect"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : compact(value.replace(/_/g, " "), 38);
}

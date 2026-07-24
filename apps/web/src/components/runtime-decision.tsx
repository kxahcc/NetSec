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
  const { t } = useI18n();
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
          <Badge tone={runtimeDecisionTone(decision.severity)}>{decision.severity}</Badge>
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
              {compact(category, 36)}
            </Badge>
          ))}
        </div>
      ) : null}
      {!compactMode && decision.task_cues.length ? (
        <ul className="compact-list">
          {decision.task_cues.slice(0, 3).map((cue, index) => (
            <li key={`${String(cue.task_id || "cue")}-${index}`}>
              <strong>{compact(cue.worker_kind || cue.task_id || "worker", 38)}</strong>{" "}
              <Badge tone={runtimeTaskTone(String(cue.status || ""))}>{String(cue.status || "unknown")}</Badge>{" "}
              {cue.action_type ? <Badge tone="ready">{compact(cue.action_type, 38)}</Badge> : null}
              <br />
              <span className="muted">{compact(cue.next_action || cue.summary || "", 180)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

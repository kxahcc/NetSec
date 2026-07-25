import { Button } from "antd";

import { Badge } from "../../components/ui";
import { AdvancedSection } from "../../components/product-workspace";
import { actorLabel, eventTypeLabel, formatTime } from "../../components/agent-conversation-utils";
import type { AgentEvent } from "../../types";
import type { Localizer } from "./cockpitTypes";

export function AuditSummaryCard({
  L,
  currentEngagementId,
  events,
  onOpenWorkspace,
}: {
  L: Localizer;
  currentEngagementId: string;
  events: AgentEvent[];
  onOpenWorkspace: (workspace: string) => void;
}) {
  if (!currentEngagementId) {
    return null;
  }

  return (
    <section className="inspector-card compact-audit">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("审计摘要", "Audit summary")}</p>
          <h3>{events.length ? eventTypeLabel(events.at(-1)?.event_type, L) : L("暂无事件", "No event yet")}</h3>
        </div>
        <Badge tone="neutral">{events.length}</Badge>
      </div>
      <p className="muted">
        {events.length
          ? L("审计事件已持续记录，可在报告中心查看完整证据与审计链。", "Audit events are being recorded; open Reports for the full evidence and audit chain.")
          : L("任务创建和 Agent 执行后，审计摘要会出现在这里。", "Audit summary appears here after task creation and Agent execution.")}
      </p>
      <div className="button-row inspector-actions">
        <Button onClick={() => onOpenWorkspace("reports")}>
          {L("查看报告与审计", "Open reports")}
        </Button>
      </div>
      {events.length ? (
        <AdvancedSection title={L("最近事件", "Recent events")} className="compact-advanced">
          {events.slice(-4).map((event) => (
            <p key={event.event_id}>
              <strong>{eventTypeLabel(event.event_type, L)}</strong>
              <span>
                {actorLabel(event.actor, L)}
                {event.created_at ? ` · ${formatTime(event.created_at)}` : ""}
              </span>
            </p>
          ))}
        </AdvancedSection>
      ) : null}
    </section>
  );
}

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
          <p className="eyebrow">{L("generated.auditSummary")}</p>
          <h3>{events.length ? eventTypeLabel(events.at(-1)?.event_type, L) : L("generated.noEventYet")}</h3>
        </div>
        <Badge tone="neutral">{events.length}</Badge>
      </div>
      <p className="muted">
        {events.length
          ? L("generated.auditEventsAreBeingRecordedOpenReportsForTheFullEvidenceAnd")
          : L("generated.auditSummaryAppearsHereAfterTaskCreationAndAgentExecution")}
      </p>
      <div className="button-row inspector-actions">
        <Button onClick={() => onOpenWorkspace("reports")}>
          {L("generated.openReports")}
        </Button>
      </div>
      {events.length ? (
        <AdvancedSection title={L("generated.recentEvents")} className="compact-advanced">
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

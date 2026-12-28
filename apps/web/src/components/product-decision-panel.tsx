import { Alert, Empty, Space, Tag, Timeline, Typography } from "antd";

import { useI18n } from "../i18n";
import { formatTimestamp } from "../product/time-format";
import type { RuntimeV3RunViewModel } from "../types/runtime-v3";
import { ReadableExcerpt } from "./readable-excerpt";
import { runtimeV3EventLabel } from "./runtime-v3-format";

const { Text } = Typography;

function actionKindLabel(key: string, L: (key: string, params?: Record<string, string | number | boolean>) => string): string {
  const i18nKey = `r3.action.${key}`;
  const label = L(i18nKey);
  return label === i18nKey ? L("r3.agent.decisionActionFallback") : label;
}

export function ProductDecisionPanel({ view }: { view: RuntimeV3RunViewModel | null }) {
  const { L } = useI18n();
  if (!view) return <Alert type="info" showIcon title={L("r3.agent.contextNoRun")} />;
  const actions = [...view.actions].slice(-8).reverse();
  const decisionEvents = view.timeline
    .filter((event) => ["model.decision", "action.accepted", "action.rejected", "context.compacted", "run.paused", "run.resumed", "run.finished"].includes(event.event_type))
    .slice(-10)
    .reverse();
  if (!actions.length && !decisionEvents.length) {
    return <Alert type="info" showIcon title={L("r3.agent.decisionNoData")} />;
  }
  return (
    <div className="r3-decision-panel">
      {actions.length ? (
        <div className="r3-decision-section">
          <Text strong>{L("r3.agent.decisionActions")}</Text>
          <Space orientation="vertical" size={8} className="r3-decision-actions">
            {actions.map((action) => (
              <div className="r3-decision-row" key={action.action_id}>
                <Tag color={action.status === "accepted" ? "green" : "red"}>
                  {L(action.status === "accepted" ? "r3.agent.decisionAccepted" : "r3.agent.decisionRejected")}
                </Tag>
                <strong>{actionKindLabel(action.kind, L)}</strong>
                {action.summary ? <ReadableExcerpt text={action.summary} limit={220} /> : null}
                <Text type="secondary" className="r3-meta">{formatTimestamp(action.occurred_at)}</Text>
              </div>
            ))}
          </Space>
        </div>
      ) : null}
      {decisionEvents.length ? (
        <div className="r3-decision-section">
          <Text strong>{L("r3.agent.decisionTimeline")}</Text>
          <Timeline
            className="r3-decision-timeline"
            items={decisionEvents.map((event) => ({
              key: `${event.sequence}-${event.event_type}`,
              content: (
                <div className="r3-decision-time-item">
                  <Text strong>{runtimeV3EventLabel(L, event.event_type)}</Text>
                  {event.summary ? <ReadableExcerpt text={event.summary} limit={220} /> : null}
                  <Text type="secondary" className="r3-meta">{formatTimestamp(event.occurred_at)}</Text>
                </div>
              ),
            }))}
          />
        </div>
      ) : null}
      {!actions.length && !decisionEvents.length ? (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.agent.decisionNoData")} />
      ) : null}
    </div>
  );
}

import { CloseOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Collapse, Descriptions, Space, Typography } from "antd";

import { Badge } from "../../components/ui";
import { nextActionLabel, roleLabel } from "../../components/agent-conversation-utils";
import type { AgentActionCandidate } from "../../types";
import { compact } from "../../ui-format";
import type { Localizer } from "./cockpitTypes";

const { Text } = Typography;

export function AgentRepairPanel({
  L,
  actions,
  busy,
  onRetry,
  onReject,
}: {
  L: Localizer;
  actions: AgentActionCandidate[];
  busy: boolean;
  onRetry: (action: AgentActionCandidate) => void;
  onReject: (action: AgentActionCandidate) => void;
}) {
  const pending = actions.filter((action) => action.status === "awaiting_user");
  if (!pending.length) return null;

  return (
    <section className="inspector-card human-gate-card" id="agent-repair-panel">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("generated.repairReflection")}</p>
          <h3>{L("generated.reviewBlockerAndRepair")}</h3>
        </div>
        <Badge tone="warn">{pending.length}</Badge>
      </div>
      <div className="gate-list">
        {pending.slice(0, 5).map((action) => {
          const blocker = String(action.suggested_profile_updates?.["runtime.blocker_category"] || action.risk || "");
          return (
            <div className="gate-card" key={action.action_id}>
              <Space orientation="vertical" size={6} style={{ width: "100%" }}>
                <Space size={8} wrap>
                  <strong>{roleLabel(action.agent_role, L)}</strong>
                  <Badge tone="warn">{L("generated.repairRequired")}</Badge>
                </Space>
                <Text>{compact(nextActionLabel(action.operator_action, L), 240)}</Text>
                <Space className="gate-actions" size={8} wrap>
                  <Button
                    size="small"
                    type="primary"
                    loading={busy}
                    icon={<ReloadOutlined />}
                    onClick={() => onRetry(action)}
                  >
                    {L("generated.retryAndContinue")}
                  </Button>
                  <Button
                    size="small"
                    danger
                    disabled={busy}
                    icon={<CloseOutlined />}
                    onClick={() => onReject(action)}
                  >
                    {L("generated.reject")}
                  </Button>
                </Space>
                <Collapse
                  ghost
                  size="small"
                  items={[
                    {
                      key: "details",
                      label: L("generated.reviewFailureAttributionAndRecovery"),
                      children: (
                        <Descriptions size="small" column={1}>
                          <Descriptions.Item label={L("generated.stage")}>{action.action_type}</Descriptions.Item>
                          <Descriptions.Item label={L("generated.blocker")}>{blocker || "-"}</Descriptions.Item>
                          <Descriptions.Item label={L("generated.repairActions")}>{action.agent_instruction || "-"}</Descriptions.Item>
                        </Descriptions>
                      ),
                    },
                  ]}
                />
              </Space>
            </div>
          );
        })}
      </div>
    </section>
  );
}

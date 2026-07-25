import { CheckOutlined, CloseOutlined, StopOutlined } from "@ant-design/icons";
import { Button, Space, Typography } from "antd";

import { Badge } from "../../components/ui";
import { actionRequestPresentation } from "../../product/action-request-presentation";
import type { ActionRequest, ActionRequestDecision } from "../../types";
import { compact } from "../../ui-format";
import type { Localizer } from "./cockpitTypes";

const { Text } = Typography;

export function HumanGatePanel({
  L,
  actionRequests,
  busy,
  onDecide,
}: {
  L: Localizer;
  actionRequests: ActionRequest[];
  busy: boolean;
  onDecide: (request: ActionRequest, decision: ActionRequestDecision) => void;
}) {
  const pending = actionRequests.filter((item) => ["proposed", "waiting_user", "failed"].includes(item.status));

  return (
    <section className="inspector-card human-gate-card" id="operator-gate-panel">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("人工确认", "Human review")}</p>
          <h3>{L("Agent 正在等待你的决定", "The Agent needs your decision")}</h3>
        </div>
        <Badge tone="warn">{pending.length}</Badge>
      </div>
      <div className="gate-list">
        {pending.slice(0, 5).map((request) => {
          const presentation = actionRequestPresentation(request, L);
          return (
            <div className="gate-card" key={request.action_request_id}>
              <Space direction="vertical" size={5} style={{ width: "100%" }}>
                <Space size={8} wrap>
                  <strong>{compact(presentation.title, 88)}</strong>
                  <Badge tone={request.risk === "high" ? "danger" : "warn"}>{presentation.riskLabel}</Badge>
                </Space>
                <Text>{compact(presentation.description, 220)}</Text>
                <Text type="secondary">{presentation.gateLabel}</Text>
                {request.status === "failed" && request.execution_error ? (
                  <Text type="danger">
                    {L("上次恢复失败：", "Last resume failed: ")}{compact(request.execution_error, 220)}
                  </Text>
                ) : null}
                <Space className="gate-actions" size={8} wrap>
                  <Button
                    className="gate-action-approve"
                    size="small"
                    type="primary"
                    loading={busy}
                    icon={<CheckOutlined />}
                    onClick={() => onDecide(request, "approve")}
                  >
                    {presentation.approveLabel}
                  </Button>
                  <Button
                    className="gate-action-reject"
                    size="small"
                    danger
                    disabled={busy}
                    icon={<CloseOutlined />}
                    onClick={() => onDecide(request, "reject")}
                  >
                    {presentation.rejectLabel}
                  </Button>
                  <Button
                    size="small"
                    disabled={busy}
                    icon={<StopOutlined />}
                    onClick={() => onDecide(request, "cancel")}
                  >
                    {presentation.cancelLabel}
                  </Button>
                </Space>
              </Space>
            </div>
          );
        })}
      </div>
    </section>
  );
}

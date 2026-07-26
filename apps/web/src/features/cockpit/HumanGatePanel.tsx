import { CheckOutlined, CloseOutlined, StopOutlined } from "@ant-design/icons";
import { Button, Collapse, Descriptions, Space, Typography } from "antd";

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
          <p className="eyebrow">{L("generated.humanReview")}</p>
          <h3>{pending.length ? L("generated.theAgentNeedsYourDecision") : L("generated.noPendingReview")}</h3>
        </div>
        <Badge tone={pending.length ? "warn" : "neutral"}>{pending.length}</Badge>
      </div>
      <div className="gate-list">
        {!pending.length ? (
          <Typography.Text type="secondary">
            {L("generated.toolCallsScopeChangesOrHighRiskActionsThatNeedReviewWill")}
          </Typography.Text>
        ) : null}
        {pending.slice(0, 5).map((request) => {
          const presentation = actionRequestPresentation(request, L);
          const toolId = String(request.resume_payload?.tool_id || "");
          const argumentsPreview = request.resume_payload?.arguments_preview;
          return (
            <div className="gate-card" key={request.action_request_id}>
              <Space orientation="vertical" size={5} style={{ width: "100%" }}>
                <Space size={8} wrap>
                  <strong>{compact(presentation.title, 88)}</strong>
                  <Badge tone={request.risk === "high" ? "danger" : "warn"}>{presentation.riskLabel}</Badge>
                </Space>
                <Text>{compact(presentation.description, 220)}</Text>
                <Text type="secondary">{presentation.gateLabel}</Text>
                {presentation.details.length ? (
                  <Descriptions className="gate-product-summary" size="small" column={1}>
                    {presentation.details.map((detail) => (
                      <Descriptions.Item key={`${request.action_request_id}:${detail.label}`} label={detail.label}>
                        {compact(detail.value, 260)}
                      </Descriptions.Item>
                    ))}
                  </Descriptions>
                ) : null}
                {request.gate_type === "tool_execution" ? (
                  <Descriptions className="gate-tool-summary" size="small" column={1}>
                    <Descriptions.Item label={L("generated.tool")}>{toolId || "-"}</Descriptions.Item>
                    <Descriptions.Item label={L("generated.proposal")}>{compact(request.proposed_action, 260)}</Descriptions.Item>
                  </Descriptions>
                ) : null}
                {request.status === "failed" && request.execution_error ? (
                  <Text type="danger">
                    {L("generated.lastResumeFailed")}{compact(request.execution_error, 220)}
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
                {request.gate_type === "tool_execution" && argumentsPreview && typeof argumentsPreview === "object" ? (
                  <Collapse
                    ghost
                    size="small"
                    items={[
                      {
                        key: "arguments",
                        label: L("generated.inspectArguments"),
                        children: <pre className="gate-argument-preview">{JSON.stringify(argumentsPreview, null, 2)}</pre>,
                      },
                    ]}
                  />
                ) : null}
                {request.gate_type !== "tool_execution" && request.proposed_action ? (
                  <Collapse
                    ghost
                    size="small"
                    items={[
                      {
                        key: "proposal",
                        label: L("action.gate.inspectProposal"),
                        children: <Text>{request.proposed_action}</Text>,
                      },
                    ]}
                  />
                ) : null}
              </Space>
            </div>
          );
        })}
      </div>
    </section>
  );
}

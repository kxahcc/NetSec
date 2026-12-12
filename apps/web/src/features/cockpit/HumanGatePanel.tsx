import { CheckOutlined, CloseOutlined, StopOutlined } from "@ant-design/icons";
import { Button, Collapse, Descriptions, Space, Typography } from "antd";
import { useCallback, useState } from "react";

import { Badge } from "../../components/ui";
import { actionRequestPresentation } from "../../product/action-request-presentation";
import type { ActionRequest, ActionRequestDecision } from "../../types";
import { compact } from "../../ui-format";
import type { Localizer } from "./cockpitTypes";

const { Text } = Typography;

export function HumanGatePanel({
  L,
  modelConfigured,
  actionRequests,
  onDecide,
}: {
  L: Localizer;
  modelConfigured: boolean;
  actionRequests: ActionRequest[];
  onDecide: (request: ActionRequest, decision: ActionRequestDecision) => Promise<void> | void;
}) {
  const [pendingActionId, setPendingActionId] = useState<string | null>(null);
  // Runtime V3 approvals have their own run-scoped endpoint. The legacy
  // action-request decision route is retired, so this panel only presents the
  // control-plane Skill publication gate that still has a dedicated handler.
  const pending = actionRequests.filter(
    (item) =>
      item.gate_type === "skill_publication" &&
      ["proposed", "waiting_user", "failed"].includes(item.status),
  );
  const submitDecision = useCallback(
    async (request: ActionRequest, decision: ActionRequestDecision) => {
      setPendingActionId(request.action_request_id);
      try {
        await onDecide(request, decision);
      } finally {
        setPendingActionId(null);
      }
    },
    [onDecide],
  );

  return (
    <section className="inspector-card human-gate-card operator-gate-card" id="operator-gate-panel">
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
          const actionPending = pendingActionId === request.action_request_id;
          const presentation = actionRequestPresentation(request, L);
          const modelRequired = request.gate_type === "host_runtime_start";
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
                {modelRequired && !modelConfigured ? (
                  <Text type="danger">{L("action.gate.modelRequired")}</Text>
                ) : null}
                {request.gate_type === "host_runtime_start" && request.resume_payload?.risk_mode_warning ? (
                  <Text type="warning" className="gate-risk-mode-warning">
                    {String(request.resume_payload.risk_mode_warning)}
                  </Text>
                ) : null}
                <Space className="gate-actions" size={8} wrap>
                  <Button
                    className="gate-action-approve"
                    size="small"
                    type="primary"
                    disabled={modelRequired && !modelConfigured}
                    loading={actionPending}
                    icon={<CheckOutlined />}
                    onClick={() => void submitDecision(request, "approve")}
                  >
                    {presentation.approveLabel}
                  </Button>
                  <Button
                    className="gate-action-reject"
                    size="small"
                    danger
                    disabled={actionPending}
                    icon={<CloseOutlined />}
                    onClick={() => void submitDecision(request, "reject")}
                  >
                    {presentation.rejectLabel}
                  </Button>
                  {request.gate_type !== "skill_publication" ? (
                    <Button
                      size="small"
                      disabled={actionPending}
                      icon={<StopOutlined />}
                      onClick={() => void submitDecision(request, "cancel")}
                    >
                      {presentation.cancelLabel}
                    </Button>
                  ) : null}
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

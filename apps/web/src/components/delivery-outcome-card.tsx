import { Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import {
  runtimeV3DeliveryModeLabel,
  runtimeV3EvaluatorStatusLabel,
} from "./runtime-v3-format";
import type {
  ProductDeliveryOutcome,
  RuntimeV3EvaluatorFeedback as Feedback,
} from "../types";

const { Text } = Typography;

function outcomeTone(status: string): string {
  if (status === "accepted") return "green";
  if (status === "rejected") return "red";
  if (status === "pending") return "blue";
  if (status === "unknown" || status === "unverified") return "gold";
  return "default";
}

export function DeliveryOutcomeCard({
  contract,
  outcome,
  evaluatorFeedback,
  authority,
}: {
  contract: Record<string, unknown>;
  outcome: ProductDeliveryOutcome | null;
  evaluatorFeedback: Feedback[];
  authority: "official_evaluator" | "none";
}) {
  const { L } = useI18n();
  const deliveryMode = String(contract.verification_mode || outcome?.delivery_mode || "");
  const status = outcome?.status || evaluatorFeedback.at(-1)?.status || "unverified";
  const statusLabel = authority === "official_evaluator"
    ? L(`v43.reports.delivery.status.${status}`)
    : ["accepted", "rejected", "pending", "unknown", "unreachable"].includes(status)
      ? runtimeV3EvaluatorStatusLabel(L, status)
      : L(`v43.reports.delivery.status.${status}`);
  const acceptedAnswer = outcome?.status === "accepted"
    && outcome.terminal_status === "succeeded"
    && outcome.terminal_reason === "evaluator_accepted"
    && outcome.answer_present
    ? outcome.answer
    : "";
  const latestReceipt = [...evaluatorFeedback]
    .reverse()
    .find((item) => item.receipt)?.receipt || null;
  return (
    <div className="v43-delivery-card">
      <div className="v43-delivery-head">
        <div className="v43-tag-row">
          {deliveryMode ? (
            <Tag color="blue">{runtimeV3DeliveryModeLabel(L, deliveryMode)}</Tag>
          ) : null}
          <Tag color={outcomeTone(status)}>
            {statusLabel}
          </Tag>
          {latestReceipt?.completed_count !== null
            && latestReceipt?.completed_count !== undefined
            && latestReceipt.total_count !== null
            && latestReceipt.total_count !== undefined ? (
              <Tag color="blue">
                {L("runtimeV3.evaluatorProgress", {
                  completed: latestReceipt.completed_count,
                  total: latestReceipt.total_count,
                })}
              </Tag>
            ) : null}
        </div>
        <Tag color={authority === "official_evaluator" ? "purple" : "default"}>
          {L(authority === "official_evaluator" ? "v43.reports.delivery.official" : "v43.reports.delivery.none")}
        </Tag>
      </div>
      <div className="v43-delivery-grid">
        <div>
          <span>{L("v43.reports.delivery.mode")}</span>
          <strong>
            {deliveryMode ? runtimeV3DeliveryModeLabel(L, deliveryMode) : L("v43.reports.delivery.notAvailable")}
          </strong>
        </div>
        <div>
          <span>{L("v43.reports.delivery.score")}</span>
          <strong>{outcome?.score !== null && outcome?.score !== undefined ? outcome.score : L("v43.reports.delivery.notAvailable")}</strong>
        </div>
        <div className="v43-delivery-wide">
          <span>{L("v43.reports.delivery.message")}</span>
          <Text>{outcome?.evaluator_message || L("v43.reports.delivery.notAvailable")}</Text>
        </div>
      </div>
      {acceptedAnswer ? (
        <div className="v43-delivery-answer">
          <span>{L("v43.reports.delivery.answer")}</span>
          <pre>{acceptedAnswer}</pre>
        </div>
      ) : null}
      {evaluatorFeedback.length > 1 ? (
        <div className="v43-delivery-history">
          <Text strong>{L("v43.reports.delivery.outcome")}</Text>
          {evaluatorFeedback.map((item) => (
            <div key={`${item.sequence}:${item.status}`}>
              <Tag color={outcomeTone(item.status)}>
                {L(`v43.reports.delivery.status.${item.status}`)}
              </Tag>
              <Text>{item.message || L("v43.reports.delivery.notAvailable")}</Text>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

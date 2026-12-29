import { Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import type { RuntimeV3EvaluatorReceipt } from "../types/runtime-v3";

const { Text } = Typography;

export function EvaluatorReceiptSummary({
  receipt,
}: {
  receipt: RuntimeV3EvaluatorReceipt;
}) {
  const { L } = useI18n();
  return (
    <>
      <Tag>{L(`runtimeV3.evaluatorDisposition.${receipt.disposition}`)}</Tag>
      {receipt.completed_count !== null
        && receipt.completed_count !== undefined
        && receipt.total_count !== null
        && receipt.total_count !== undefined ? (
          <Text type="secondary">
            {" "}· {L("runtimeV3.evaluatorProgress", {
              completed: receipt.completed_count,
              total: receipt.total_count,
            })}
          </Text>
        ) : null}
      {receipt.accepted_answer ? (
        <div className="r3-evaluator-answer">
          <Text type="secondary">{L("runtimeV3.finding.verifiedResult")}</Text>
          <code>{receipt.accepted_answer}</code>
        </div>
      ) : null}
    </>
  );
}

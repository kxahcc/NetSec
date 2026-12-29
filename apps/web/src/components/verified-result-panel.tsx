import { SafetyCertificateFilled } from "@ant-design/icons";
import { Tag } from "antd";

import { useI18n } from "../i18n";
import type { ProductDeliveryOutcome } from "../types";

export interface VerifiedResultModel {
  value: string;
  sha256?: string;
  source?: string;
  sequence?: number;
  submissionId?: string;
}

export function verifiedResultFromDeliveryOutcome(
  outcome: ProductDeliveryOutcome | null | undefined,
): VerifiedResultModel | null {
  if (
    !outcome
    || outcome.status !== "accepted"
    || outcome.terminal_status !== "succeeded"
    || outcome.terminal_reason !== "evaluator_accepted"
    || !outcome.answer_present
    || !outcome.answer
  ) {
    return null;
  }
  return {
    value: outcome.answer,
    sha256: outcome.answer_sha256,
    source: outcome.terminal_reason || "evaluator_accepted",
    sequence: outcome.sequence || undefined,
    submissionId: outcome.submission_id || undefined,
  };
}

export function VerifiedResultPanel({
  result,
  compact = false,
}: {
  result: VerifiedResultModel;
  compact?: boolean;
}) {
  const { L } = useI18n();
  return (
    <section className={`verified-result-panel${compact ? " compact" : ""}`}>
      <div className="verified-result-mark" aria-hidden="true">
        <SafetyCertificateFilled />
      </div>
      <div className="verified-result-body">
        <span className="verified-result-kicker">
          {L("runtimeV3.finding.verifiedResult")}
        </span>
        <code className="verified-result-value">{result.value}</code>
        <div className="verified-result-meta">
          <Tag color="success">
            {L("runtimeV3.finding.evaluatorAccepted")}
          </Tag>
        </div>
      </div>
    </section>
  );
}

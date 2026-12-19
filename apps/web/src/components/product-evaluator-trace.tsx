import { DownloadOutlined } from "@ant-design/icons";
import { Button, Empty, Tag, Typography } from "antd";

import { api } from "../api";
import { useI18n } from "../i18n";
import type { RuntimeV3EvaluatorFeedback } from "../types/runtime-v3";
import { runtimeV3EvaluatorStatusLabel, runtimeV3EvaluatorTone } from "./runtime-v3-format";

const { Text } = Typography;

function tagColor(tone: string): string {
  if (tone === "success") return "green";
  if (tone === "processing") return "blue";
  if (tone === "warning") return "orange";
  if (tone === "error") return "red";
  return "default";
}

export function ProductEvaluatorTrace({
  feedback,
  configured = true,
  runId = "",
}: {
  feedback: RuntimeV3EvaluatorFeedback[];
  configured?: boolean;
  runId?: string;
}) {
  const { L } = useI18n();
  if (!feedback.length) {
    return (
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={L(configured ? "r3.professional.evaluatorEmpty" : "r3.professional.evaluatorNotConfigured")}
      />
    );
  }
  return (
    <div className="r3-evaluator-trace">
      {[...feedback].reverse().map((item) => (
        <div className="r3-evaluator-row" key={`${item.sequence}-${item.submission_id}`}>
          <Tag color={tagColor(runtimeV3EvaluatorTone(item.status))}>{runtimeV3EvaluatorStatusLabel(L, item.status)}</Tag>
          <div className="r3-evaluator-copy">
            <Text strong>{item.submission_id || L("r3.professional.evaluatorTitle")}</Text>
            {item.score !== null && item.score !== undefined ? <Text type="secondary"> · score {item.score}</Text> : null}
            {item.message ? <Text>{item.message}</Text> : null}
            <Text type="secondary" className="r3-meta">#{item.sequence}</Text>
            {item.artifact_id ? (
              <Button
                type="link"
                size="small"
                icon={<DownloadOutlined />}
                disabled={!runId}
                onClick={() => void api.downloadRuntimeV3Artifact(runId, item.artifact_id)}
              >
                {L("r3.professional.evaluatorArtifact")}: {item.artifact_id}
              </Button>
            ) : null}
          </div>
        </div>
      ))}
    </div>
  );
}

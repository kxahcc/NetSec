import { DownloadOutlined, EyeOutlined } from "@ant-design/icons";
import { Button, Empty, Tag, Typography } from "antd";
import { useState } from "react";

import { api } from "../api";
import { useI18n } from "../i18n";
import type { RuntimeV3Artifact, RuntimeV3EvaluatorFeedback } from "../types/runtime-v3";
import { ArtifactPreviewDrawer } from "./artifact-preview-drawer";
import { EvaluatorReceiptSummary } from "./evaluator-receipt-summary";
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
  artifacts = [],
}: {
  feedback: RuntimeV3EvaluatorFeedback[];
  configured?: boolean;
  runId?: string;
  artifacts?: RuntimeV3Artifact[];
}) {
  const { L } = useI18n();
  const [previewArtifact, setPreviewArtifact] = useState<RuntimeV3Artifact | null>(null);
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
            <Text strong>{L("r3.professional.evaluatorTitle")}</Text>
            {item.receipt ? <EvaluatorReceiptSummary receipt={item.receipt} /> : null}
            {item.score !== null && item.score !== undefined ? (
              <Text type="secondary"> · {L("runtimeV3.run.evaluatorScore", { score: item.score })}</Text>
            ) : null}
            {item.message ? <Text>{item.message}</Text> : null}
            {item.artifact_id ? (
              <div className="r3-evaluator-actions">
                {artifacts.find((artifact) => artifact.artifact_id === item.artifact_id) ? (
                  <Button
                    type="link"
                    size="small"
                    icon={<EyeOutlined />}
                    disabled={!runId}
                    onClick={() => setPreviewArtifact(
                      artifacts.find((artifact) => artifact.artifact_id === item.artifact_id) || null,
                    )}
                  >
                    {L("v43.reports.artifact.preview")}
                  </Button>
                ) : null}
                <Button
                  type="link"
                  size="small"
                  icon={<DownloadOutlined />}
                  disabled={!runId}
                  onClick={() => void api.downloadRuntimeV3Artifact(runId, item.artifact_id)}
                >
                  {L("r3.professional.evaluatorArtifact")}
                </Button>
              </div>
            ) : null}
          </div>
        </div>
      ))}
      <ArtifactPreviewDrawer
        open={Boolean(previewArtifact)}
        runId={runId}
        artifact={previewArtifact}
        onClose={() => setPreviewArtifact(null)}
        onDownload={(artifactId) => void api.downloadRuntimeV3Artifact(runId, artifactId)}
      />
    </div>
  );
}

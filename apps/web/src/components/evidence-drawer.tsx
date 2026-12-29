import { DownloadOutlined, EyeOutlined } from "@ant-design/icons";
import { Button, Drawer, Empty, Tag, Typography } from "antd";
import { useState } from "react";

import { useI18n } from "../i18n";
import type { RunReportDetailView } from "../types/product-v3";
import type { RuntimeV3Artifact } from "../types/runtime-v3";
import { ArtifactPreviewDrawer } from "./artifact-preview-drawer";
import { ReadableExcerpt } from "./readable-excerpt";
import {
  formatRuntimeV3Bytes,
  runtimeV3MediaTypeLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3ObservationStatusLabel,
  runtimeV3UserTarget,
} from "./runtime-v3-format";

const { Text } = Typography;

export function EvidenceDrawer({
  open,
  evidenceId,
  detail,
  onClose,
  onDownloadArtifact,
  downloadingArtifactId = "",
}: {
  open: boolean;
  evidenceId: string;
  detail: RunReportDetailView | null;
  onClose: () => void;
  onDownloadArtifact: (artifactId: string) => void;
  downloadingArtifactId?: string;
}) {
  const { L } = useI18n();
  const [previewArtifact, setPreviewArtifact] = useState<RuntimeV3Artifact | null>(null);
  const evidence = detail?.evidence.find((item) => item.evidence_id === evidenceId) || null;
  const observation = evidence
    ? detail?.observations.find((item) => item.observation_id === evidence.observation_id) || null
    : null;
  const artifact = evidence?.artifact_id
    ? detail?.artifacts.find((item) => item.artifact_id === evidence.artifact_id) || null
    : null;
  return (
    <>
      <Drawer
      open={open}
      title={L("v43.reports.evidence.title")}
      size={560}
      destroyOnHidden
      onClose={onClose}
    >
      {!evidence ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={L("v43.reports.proof.notLinked")}
        />
      ) : (
        <div className="v43-evidence-drawer">
          <section className="v43-evidence-card">
            <div className="v43-card-top">
              <div>
                <strong>
                  {evidence.kind
                    ? runtimeV3ObservationKindLabel(L, evidence.kind)
                    : L("v43.reports.evidence.title")}
                </strong>
                <span>{L("v43.reports.evidence.summary")}</span>
                <ReadableExcerpt
                  text={evidence.summary}
                  limit={320}
                  className="v43-evidence-readable-summary"
                />
                {evidence.action_summary ? (
                  <>
                    <span>{L("v43.reports.evidence.action")}</span>
                    <code className="v43-action-summary">{evidence.action_summary}</code>
                  </>
                ) : null}
              </div>
            </div>
            <div className="v43-evidence-grid">
              <div className="v43-evidence-wide">
                <span>{L("runtimeV3.run.target")}</span>
                <Text>{runtimeV3UserTarget(L, evidence.target)}</Text>
              </div>
            </div>
          </section>
          <section className="v43-evidence-card">
            <strong>{L("v43.reports.evidence.observationSection")}</strong>
            {observation ? (
              <div className="v43-evidence-grid">
                {observation.kind && observation.kind !== evidence.kind ? (
                  <div>
                    <span>{L("v43.reports.evidence.kind")}</span>
                    <strong>{runtimeV3ObservationKindLabel(L, observation.kind)}</strong>
                  </div>
                ) : null}
                <div>
                  <span>{L("v43.reports.evidence.status")}</span>
                  <strong>{observation.status ? runtimeV3ObservationStatusLabel(L, observation.status) : L("v43.reports.delivery.notAvailable")}</strong>
                </div>
                {observation.summary && observation.summary !== evidence.summary ? (
                  <div className="v43-evidence-wide">
                    <span>{L("v43.reports.evidence.observationSummary")}</span>
                    <ReadableExcerpt text={observation.summary} limit={360} />
                  </div>
                ) : null}
              </div>
            ) : <Text type="secondary">{L("v43.reports.evidence.noObservation")}</Text>}
          </section>
          <section className="v43-evidence-card">
            <strong>{L("v43.reports.proof.nodeArtifact")}</strong>
            {artifact ? (
              <div className="v43-artifact-card">
                <div className="v43-card-top">
                  <div>
                    {artifact.summary && artifact.summary !== evidence.summary ? (
                      <ReadableExcerpt text={artifact.summary} limit={200} />
                    ) : (
                      <Text strong>{L("v43.reports.proof.nodeArtifact")}</Text>
                    )}
                  </div>
                  <Tag>{runtimeV3MediaTypeLabel(L, artifact.media_type)}</Tag>
                </div>
                <div className="v43-evidence-grid">
                  <div>
                    <span>{L("v43.reports.evidence.size")}</span>
                    <strong>{formatRuntimeV3Bytes(artifact.size)}</strong>
                  </div>
                </div>
                <div className="v43-artifact-actions">
                  <Button
                    icon={<EyeOutlined />}
                    onClick={() => setPreviewArtifact(artifact)}
                  >
                    {L("v43.reports.artifact.preview")}
                  </Button>
                  <Button
                    icon={<DownloadOutlined />}
                    loading={downloadingArtifactId === artifact.artifact_id}
                    onClick={() => onDownloadArtifact(artifact.artifact_id)}
                  >
                    {L("v43.reports.evidence.download")}
                  </Button>
                </div>
              </div>
            ) : <Text type="secondary">{L("v43.reports.evidence.noArtifact")}</Text>}
          </section>
        </div>
      )}
      </Drawer>
      <ArtifactPreviewDrawer
        open={Boolean(previewArtifact)}
        runId={detail?.run_id || ""}
        artifact={previewArtifact}
        onClose={() => setPreviewArtifact(null)}
        onDownload={onDownloadArtifact}
        downloading={Boolean(
          previewArtifact && downloadingArtifactId === previewArtifact.artifact_id,
        )}
      />
    </>
  );
}

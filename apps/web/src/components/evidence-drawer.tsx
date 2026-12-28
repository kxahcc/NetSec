import { DownloadOutlined } from "@ant-design/icons";
import { Button, Collapse, Drawer, Empty, Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import type { RunReportDetailView } from "../types/product-v3";
import { ReadableExcerpt, TechnicalRawText } from "./readable-excerpt";
import {
  formatRuntimeV3Bytes,
  runtimeV3MediaTypeLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3ObservationStatusLabel,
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
  const evidence = detail?.evidence.find((item) => item.evidence_id === evidenceId) || null;
  const observation = evidence
    ? detail?.observations.find((item) => item.observation_id === evidence.observation_id) || null
    : null;
  const artifact = evidence?.artifact_id
    ? detail?.artifacts.find((item) => item.artifact_id === evidence.artifact_id) || null
    : null;
  return (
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
                    : evidence.evidence_id}
                </strong>
                <ReadableExcerpt
                  text={evidence.summary}
                  limit={320}
                  className="v43-evidence-readable-summary"
                />
                <Text code>{evidence.evidence_id}</Text>
              </div>
              {evidence.kind ? <Tag color="blue">{runtimeV3ObservationKindLabel(L, evidence.kind)}</Tag> : null}
            </div>
            <div className="v43-evidence-grid">
              <div>
                <span>{L("v43.reports.evidence.kind")}</span>
                <strong>{evidence.kind ? runtimeV3ObservationKindLabel(L, evidence.kind) : L("v43.reports.delivery.notAvailable")}</strong>
              </div>
              <div>
                <span>{L("v43.reports.evidence.observation")}</span>
                <strong>{evidence.observation_id || L("v43.reports.evidence.noObservation")}</strong>
              </div>
              <div className="v43-evidence-wide">
                <span>{L("runtimeV3.run.target")}</span>
                <Text>{evidence.target || L("v43.reports.delivery.notAvailable")}</Text>
              </div>
            </div>
          </section>
          <section className="v43-evidence-card">
            <strong>{L("v43.reports.proof.nodeEvidence")}</strong>
            {observation ? (
              <div className="v43-evidence-grid">
                <div>
                  <span>{L("v43.reports.evidence.kind")}</span>
                  <strong>{observation.kind ? runtimeV3ObservationKindLabel(L, observation.kind) : L("v43.reports.delivery.notAvailable")}</strong>
                </div>
                <div>
                  <span>{L("v43.reports.run.status")}</span>
                  <strong>{observation.status ? runtimeV3ObservationStatusLabel(L, observation.status) : L("v43.reports.delivery.notAvailable")}</strong>
                </div>
                <div className="v43-evidence-wide">
                  <span>{L("v43.reports.proof.nodeObservation")}</span>
                  <ReadableExcerpt text={observation.summary} limit={360} />
                </div>
                <div className="v43-evidence-wide">
                  <span>{L("v43.reports.evidence.observation")}</span>
                  <Text code>{observation.observation_id}</Text>
                </div>
              </div>
            ) : <Text type="secondary">{L("v43.reports.evidence.noObservation")}</Text>}
          </section>
          <section className="v43-evidence-card">
            <strong>{L("v43.reports.proof.nodeArtifact")}</strong>
            {artifact ? (
              <div className="v43-artifact-card">
                <div className="v43-card-top">
                  <div>
                    {artifact.summary ? (
                      <ReadableExcerpt text={artifact.summary} limit={200} />
                    ) : (
                      <Text strong>{artifact.artifact_id}</Text>
                    )}
                    <Text code>{artifact.artifact_id}</Text>
                  </div>
                  <Tag>{runtimeV3MediaTypeLabel(L, artifact.media_type)}</Tag>
                </div>
                <div className="v43-evidence-grid">
                  <div>
                    <span>{L("v43.reports.evidence.size")}</span>
                    <strong>{formatRuntimeV3Bytes(artifact.size)}</strong>
                  </div>
                  <div className="v43-evidence-wide">
                    <span>{L("v43.reports.evidence.sha256")}</span>
                    <Text code>{artifact.sha256 || L("v43.reports.delivery.notAvailable")}</Text>
                  </div>
                </div>
                <Button
                  icon={<DownloadOutlined />}
                  loading={downloadingArtifactId === artifact.artifact_id}
                  onClick={() => onDownloadArtifact(artifact.artifact_id)}
                >
                  {L("v43.reports.evidence.download")}
                </Button>
              </div>
            ) : <Text type="secondary">{L("v43.reports.evidence.noArtifact")}</Text>}
          </section>
          <section className="v43-evidence-card v43-evidence-technical">
            <Collapse
              ghost
              items={[{
                key: "technical-record",
                label: L("v43.reports.evidence.technicalRecord"),
                children: (
                  <div className="v43-evidence-raw-stack">
                    <span>{L("v43.reports.evidence.rawEvidenceSummary")}</span>
                    <TechnicalRawText text={evidence.summary} />
                    {observation?.summary ? (
                      <>
                        <span>{L("v43.reports.evidence.rawObservationSummary")}</span>
                        <TechnicalRawText text={observation.summary} />
                      </>
                    ) : null}
                  </div>
                ),
              }]}
            />
          </section>
        </div>
      )}
    </Drawer>
  );
}

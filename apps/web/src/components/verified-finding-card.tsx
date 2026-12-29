import {
  CheckCircleFilled,
  DatabaseOutlined,
  EyeOutlined,
  FileSearchOutlined,
  SafetyCertificateOutlined,
} from "@ant-design/icons";
import { Button, Drawer, Empty, Space, Tag, Typography } from "antd";
import { useState } from "react";

import { useI18n } from "../i18n";
import { MarkdownExcerpt } from "./markdown-view";
import { PagedItems } from "./paged-items";
import { ReadableExcerpt } from "./readable-excerpt";
import { runtimeV3ObservationKindLabel, runtimeV3UserTarget } from "./runtime-v3-format";
import {
  VerifiedResultPanel,
  type VerifiedResultModel,
} from "./verified-result-panel";

const { Text } = Typography;

export interface VerifiedFindingEvidenceModel {
  evidenceId: string;
  label?: string;
  summary?: string;
  actionSummary?: string;
  target?: string;
  kind?: string;
}

export interface VerifiedFindingCardModel {
  findingId: string;
  title: string;
  summary: string;
  evidenceIds: string[];
  verdictLabels: string[];
  verdictCount?: number;
  aliases: string[];
  runId?: string;
  proofComplete?: boolean | null;
  verifiedResult?: VerifiedResultModel | null;
  evidenceItems?: VerifiedFindingEvidenceModel[];
}

function normalizedCopy(value: string): string {
  return String(value || "").trim().replace(/\s+/g, " ");
}

function titleRepeatsSummary(title: string, summary: string): boolean {
  const left = normalizedCopy(title).replace(/(?:…|\.\.\.)$/u, "");
  const right = normalizedCopy(summary);
  return Boolean(left && right && (right.startsWith(left) || left.startsWith(right)));
}

export function VerifiedFindingCard({
  finding,
  onOpenEvidence,
  onOpenRun,
}: {
  finding: VerifiedFindingCardModel;
  onOpenEvidence?: (evidenceId: string) => void;
  onOpenRun?: (runId: string) => void;
}) {
  const { L } = useI18n();
  const [open, setOpen] = useState(false);
  const rawTitle = finding.title || L("runtimeV3.run.findingFallback");
  const repeatedTitle = titleRepeatsSummary(rawTitle, finding.summary);
  const title = repeatedTitle
    ? L("runtimeV3.finding.verifiedFindingTitle")
    : rawTitle;
  const evidenceCount = finding.evidenceIds.length;
  const verdictCount = finding.verdictCount ?? finding.verdictLabels.length;
  const evidenceById = new Map(
    (finding.evidenceItems || []).map((item) => [item.evidenceId, item]),
  );
  return (
    <>
      <article className="verified-finding-card">
        <div className="verified-finding-main">
          <div className="verified-finding-kicker">
            <CheckCircleFilled />
            <span>{L("runtimeV3.finding.confirmed")}</span>
          </div>
          <h4>{title}</h4>
          {finding.verifiedResult ? (
            <VerifiedResultPanel result={finding.verifiedResult} compact />
          ) : null}
          {finding.summary && (repeatedTitle || finding.summary !== rawTitle) ? (
            <MarkdownExcerpt
              markdown={finding.summary}
              className="verified-finding-summary"
              collapsible
            />
          ) : !finding.verifiedResult ? (
            <Text type="secondary">{L("runtimeV3.finding.noSummary")}</Text>
          ) : null}
        </div>
        <div className="verified-finding-side">
          <div className="verified-finding-meta">
            <span><DatabaseOutlined /> {L("runtimeV3.finding.evidenceCount", { count: evidenceCount })}</span>
            {verdictCount ? (
              <span><SafetyCertificateOutlined /> {L("runtimeV3.finding.verdictCount", { count: verdictCount })}</span>
            ) : null}
            {finding.proofComplete === true ? (
              <Tag color="success">{L("runtimeV3.finding.proofComplete")}</Tag>
            ) : finding.proofComplete === false ? (
              <Tag color="warning">{L("runtimeV3.finding.proofIncomplete")}</Tag>
            ) : null}
          </div>
          <Button type="primary" ghost icon={<EyeOutlined />} onClick={() => setOpen(true)}>
            {L("runtimeV3.finding.details")}
          </Button>
        </div>
      </article>
      <Drawer
        open={open}
        size={680}
        title={L("runtimeV3.finding.drawerTitle")}
        onClose={() => setOpen(false)}
      >
        <div className="verified-finding-drawer">
          <section>
            <span className="verified-finding-label">{L("runtimeV3.finding.confirmed")}</span>
            <h3>{title}</h3>
            {finding.verifiedResult ? (
              <VerifiedResultPanel result={finding.verifiedResult} />
            ) : null}
            {finding.summary && (repeatedTitle || finding.summary !== rawTitle) ? (
              <MarkdownExcerpt
                markdown={finding.summary}
                className="verified-finding-full-copy"
                collapsible
              />
            ) : null}
          </section>
          <section className="verified-finding-facts">
            <div><span>{L("runtimeV3.finding.evidenceCountLabel")}</span><strong>{evidenceCount}</strong></div>
            <div><span>{L("runtimeV3.finding.verdictCountLabel")}</span><strong>{verdictCount}</strong></div>
          </section>
          {finding.verdictLabels.length ? (
            <section>
              <span className="verified-finding-label">{L("runtimeV3.finding.verdicts")}</span>
              <div className="verified-finding-pill-row">
                {finding.verdictLabels.map((label, index) => <Tag key={`${label}:${index}`}>{label}</Tag>)}
              </div>
            </section>
          ) : null}
          <section>
            <span className="verified-finding-label">{L("runtimeV3.finding.evidenceList")}</span>
            {finding.evidenceIds.length ? (
              <PagedItems
                items={finding.evidenceIds}
                pageSize={8}
                resetKey={finding.findingId}
                className="verified-finding-evidence-list"
                getKey={(id) => id}
                renderItem={(id) => {
                  const item = evidenceById.get(id);
                  return (
                    <div className="verified-finding-evidence-row">
                      <div className="verified-finding-evidence-copy">
                        {item ? (
                          <>
                            <Text strong>
                              {item.label
                                || (item.kind ? runtimeV3ObservationKindLabel(L, item.kind) : "")
                                || L("runtimeV3.run.observationsTitle")}
                            </Text>
                            {item.summary ? (
                              <ReadableExcerpt text={item.summary} limit={200} />
                            ) : null}
                            {item.actionSummary ? (
                              <code className="verified-finding-action-summary">{item.actionSummary}</code>
                            ) : null}
                            {item.target ? (
                              <Text type="secondary">{runtimeV3UserTarget(L, item.target)}</Text>
                            ) : null}
                          </>
                        ) : (
                          <Text type="secondary">{L("v43.reports.proof.notLinked")}</Text>
                        )}
                      </div>
                      {onOpenEvidence ? (
                        <Button
                          size="small"
                          type="link"
                          icon={<FileSearchOutlined />}
                          onClick={() => {
                            setOpen(false);
                            onOpenEvidence(id);
                          }}
                        >
                          {L("v43.reports.proof.openEvidence")}
                        </Button>
                      ) : null}
                    </div>
                  );
                }}
              />
            ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("runtimeV3.run.notAvailable")} />}
          </section>
          {onOpenRun && finding.runId ? (
            <Space>
              <Button type="primary" onClick={() => onOpenRun(finding.runId || "")}>
                {L("v43.reports.findings.openRun")}
              </Button>
            </Space>
          ) : null}
        </div>
      </Drawer>
    </>
  );
}

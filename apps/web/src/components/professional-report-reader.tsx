import { FileMarkdownOutlined } from "@ant-design/icons";
import { Empty, Tag, Typography } from "antd";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { useI18n } from "../i18n";
import type { ReportDocumentView } from "../types";

const { Text } = Typography;

function shortDigest(value: string): string {
  if (!value) return "";
  return value.length <= 22 ? value : `${value.slice(0, 12)}…${value.slice(-8)}`;
}

export function ProfessionalReportReader({
  documents,
  language,
}: {
  documents: ReportDocumentView[];
  language: "zh-CN" | "en-US";
}) {
  const { L } = useI18n();
  const document = documents.find((item) => item.language === language)
    || documents[0]
    || null;
  if (!document) {
    return (
      <div className="professional-report-reader empty">
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={L("v43.reports.runs.noReport")}
        />
      </div>
    );
  }
  const languageLabel = L(
    document.language === "zh-CN"
      ? "v43.reports.language.zh-CN"
      : "v43.reports.language.en-US",
  );
  return (
    <section className="professional-report-reader">
      <header className="professional-report-reader-head">
        <div>
          <p className="eyebrow">{L("v43.reports.professionalReadout")}</p>
          <h3>
            <FileMarkdownOutlined aria-hidden="true" />
            <span>{document.title}</span>
          </h3>
        </div>
        <div className="professional-report-meta">
          <Tag color="blue">{languageLabel}</Tag>
          <Text code title={document.archive_path}>{document.archive_path}</Text>
          <Text type="secondary" title={document.content_sha256}>
            {L("v43.reports.contentSha", {
              sha: shortDigest(document.content_sha256),
            })}
          </Text>
        </div>
      </header>
      <div className="report-markdown v43-final-report-body professional-report-markdown">
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{document.markdown}</ReactMarkdown>
      </div>
      <footer className="professional-report-reader-foot">
        <Text type="secondary">{L("v43.reports.canonicalSnapshotNote")}</Text>
      </footer>
    </section>
  );
}

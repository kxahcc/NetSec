import { DownloadOutlined, FileMarkdownOutlined } from "@ant-design/icons";
import { Button, Empty, Segmented, Space } from "antd";
import { useEffect, useState } from "react";

import { useI18n } from "../i18n";
import type { ReportDocumentView } from "../types";
import { MarkdownView } from "./markdown-view";

type ReportLanguage = "zh-CN" | "en-US";

function downloadDocument(document: ReportDocumentView): void {
  const blob = new Blob([document.markdown], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = window.document.createElement("a");
  anchor.href = url;
  anchor.download = document.filename;
  window.document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

export function ProfessionalReportReader({
  documents,
  language,
  onLanguageChange,
  onDownload,
}: {
  documents: ReportDocumentView[];
  language: ReportLanguage;
  onLanguageChange?: (language: ReportLanguage) => void;
  onDownload?: (document: ReportDocumentView) => void;
}) {
  const { L } = useI18n();
  const [internalLanguage, setInternalLanguage] = useState<ReportLanguage>(language);

  useEffect(() => {
    setInternalLanguage(language);
  }, [language]);

  if (!documents.length) {
    return (
      <div className="professional-report-reader empty">
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={L("v43.reports.runs.noReport")}
        />
      </div>
    );
  }

  const activeLanguage = onLanguageChange ? language : internalLanguage;
  const available = new Set(documents.map((item) => item.language));
  const document = documents.find((item) => item.language === activeLanguage)
    || documents[0];
  const changeLanguage = (value: ReportLanguage) => {
    if (onLanguageChange) onLanguageChange(value);
    else setInternalLanguage(value);
  };

  return (
    <section className="professional-report-reader">
      <header className="professional-report-reader-head">
        <div className="professional-report-reader-title">
          <p className="eyebrow">{L("v43.reports.professionalReadout")}</p>
          <h3>
            <FileMarkdownOutlined aria-hidden="true" />
            <span>{document.title}</span>
          </h3>
        </div>
        <Space wrap className="professional-report-actions">
          <Segmented
            value={document.language}
            onChange={(value) => changeLanguage(value as ReportLanguage)}
            aria-label={L("v43.reports.languageLabel")}
            options={[
              {
                label: L("v43.reports.language.zh-CN"),
                value: "zh-CN",
                disabled: !available.has("zh-CN"),
              },
              {
                label: L("v43.reports.language.en-US"),
                value: "en-US",
                disabled: !available.has("en-US"),
              },
            ]}
          />
          <Button
            icon={<DownloadOutlined />}
            onClick={() => (onDownload ? onDownload(document) : downloadDocument(document))}
          >
            {L("runtimeV3.run.downloadReport")}
          </Button>
        </Space>
      </header>
      <MarkdownView
        markdown={document.markdown}
        className="report-markdown professional-report-markdown"
        hideLeadingHeading
      />
    </section>
  );
}

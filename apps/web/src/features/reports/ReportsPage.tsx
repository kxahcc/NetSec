import { DownloadOutlined, FolderOpenOutlined, ReloadOutlined } from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Collapse,
  Empty,
  Pagination,
  Segmented,
  Skeleton,
  Space,
  Tabs,
  Tag,
  Typography,
} from "antd";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { api } from "../../api";
import { EvidenceDrawer } from "../../components/evidence-drawer";
import { ProfessionalReportReader } from "../../components/professional-report-reader";
import { ReportBlockReader } from "../../components/report-block-reader";
import { verifiedResultFromDeliveryOutcome } from "../../components/verified-result-panel";
import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { WorkspaceOverview } from "../../components/product-workspace";
import {
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { consumeSelectedRun, rememberSelectedRun } from "../../product/handoff";
import { formatCount } from "../../product/number-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { usePaging } from "../../product/table-paging";
import { formatTimestamp } from "../../product/time-format";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  ProjectDossierView,
  ProductRunBrief,
  ReportBlock,
  RunReportDetailView,
} from "../../types";

const { Paragraph, Text } = Typography;

type ReportViewMode = "dossier" | "runs";
type ExportKind = "dossier" | "run";
type ExportFormat = "markdown" | "json";
type ReportLanguage = "zh-CN" | "en-US";

const MARKDOWN_FORMAT: ExportFormat = "markdown";

function reportStatusTone(status: string): string {
  return runtimeV3ReportStatusTone(status);
}

function statusTone(status: string): string {
  return runtimeV3StatusTone(status);
}

function runSummaryBlock(detail: RunReportDetailView | null): ReportBlock | null {
  return detail?.blocks.find((block) => block.block_kind === "run_summary") || null;
}

export function ReportsPage({
  currentProjectId = "",
  onSelectProject,
  onOpenWorkspace,
}: {
  currentProjectId?: string;
  onSelectProject?: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L, locale } = useI18n();
  const { message } = AntApp.useApp();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const [handedRunId] = useState(() => consumeSelectedRun());
  const [viewMode, setViewMode] = useState<ReportViewMode>(handedRunId ? "runs" : "dossier");
  const [reportLanguage, setReportLanguage] = useState<ReportLanguage>(locale);
  const [selectedRunId, setSelectedRunId] = useState(handedRunId);
  const [evidenceId, setEvidenceId] = useState("");
  const [exportBusy, setExportBusy] = useState("");
  const [actionError, setActionError] = useState("");
  const previousProjectId = useRef(currentProjectId);

  const dossierQuery = useQuery({
    queryKey: productQueryKeys.dossier(currentProjectId || "none"),
    queryFn: () => productApi.getProjectDossier(currentProjectId),
    enabled: Boolean(currentProjectId),
    refetchInterval: 8000,
  });
  const dossier = dossierQuery.data || null;
  const runs = useMemo(() => dossier?.runs || [], [dossier?.runs]);

  useEffect(() => {
    if (!previousProjectId.current || previousProjectId.current === currentProjectId) {
      previousProjectId.current = currentProjectId;
      return;
    }
    previousProjectId.current = currentProjectId;
    setSelectedRunId("");
    setEvidenceId("");
  }, [currentProjectId]);

  useEffect(() => {
    setReportLanguage(locale);
  }, [locale]);

  useEffect(() => {
    if (dossierQuery.isLoading) return;
    if (!runs.length) {
      if (selectedRunId) setSelectedRunId("");
      return;
    }
    if (!selectedRunId || !runs.some((run) => run.run_id === selectedRunId)) {
      setSelectedRunId(runs[0].run_id);
    }
  }, [dossierQuery.isLoading, runs, selectedRunId]);

  const reportQuery = useQuery({
    queryKey: productQueryKeys.reportDetail(currentProjectId, selectedRunId || "none"),
    queryFn: () => productApi.getRunReportDetail(currentProjectId, selectedRunId),
    enabled: Boolean(currentProjectId && selectedRunId && viewMode === "runs"),
    refetchInterval: 8000,
    retry: false,
  });
  const report = reportQuery.data || null;
  const artifactDownload = useMutation({
    mutationFn: (artifactId: string) =>
      api.downloadRuntimeV3Artifact(selectedRunId, artifactId),
  });

  const refresh = () => {
    void dossierQuery.refetch();
    if (viewMode === "runs" && selectedRunId) void reportQuery.refetch();
  };

  const exportCurrent = async (kind: ExportKind, format: ExportFormat) => {
    if (!currentProjectId || (kind === "run" && !selectedRunId)) return;
    setExportBusy(`${kind}:${format}`);
    setActionError("");
    try {
      const result = kind === "dossier"
        ? await productApi.exportProjectDossier(currentProjectId, format, reportLanguage)
        : await productApi.exportRunReport(currentProjectId, selectedRunId, format, reportLanguage);
      const blob = new Blob([result.content], { type: result.media_type });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = result.filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 0);
      message.success(L("v43.reports.exported"));
    } catch (caught) {
      setActionError(userFacingErrorMessage(caught, L) || L("v43.reports.exportFailed"));
    } finally {
      setExportBusy("");
    }
  };

  const selectedProject = projects.find((project) => project.project_id === currentProjectId) || null;
  const selectedRun = runs.find((run) => run.run_id === selectedRunId) || null;
  const summaryBlock = runSummaryBlock(report);
  const confirmedFindings = dossier?.confirmed_findings.length || 0;
  const finalReports = dossier?.run_report_ids.length || 0;
  const sourceRuns = dossier?.source_run_ids.length || 0;
  const missingReports = dossier?.missing_report_run_ids.length || 0;
  const pendingDeliveries = dossier?.pending_delivery_run_ids.length || 0;

  return (
    <div className="span-12 runtime-v3-page-stack v43-reports-page">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.reports.eyebrow")}
        title={L("runtimeV3.reports.title")}
        description={L("runtimeV3.reports.description")}
        metrics={[
          { label: L("v43.reports.metricFindings"), value: formatCount(confirmedFindings) },
          { label: L("v43.reports.metricReports"), value: formatCount(finalReports) },
          { label: L("v43.reports.metricRuns"), value: formatCount(sourceRuns) },
          { label: L("v43.reports.metricPending"), value: formatCount(pendingDeliveries) },
        ]}
        actions={(
          <Space wrap>
            <Button
              icon={<ReloadOutlined />}
              loading={dossierQuery.isFetching || reportQuery.isFetching}
              onClick={refresh}
            >
              {L("common.refresh")}
            </Button>
            <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("project_tasks")}>
              {L("runtimeV3.reports.openTaskCenter")}
            </Button>
          </Space>
        )}
      />

      <ProductProjectContextBar
        projects={projects}
        currentProjectId={currentProjectId}
        onSelectProject={(projectId) => onSelectProject?.(projectId)}
        onOpenProjects={() => window.scrollTo({ top: 0, behavior: "smooth" })}
        loading={projectsQuery.isFetching}
      />

      <section className="panel span-12 v43-report-toolbar">
        <div>
          <p className="eyebrow">{L("runtimeV3.reports.eyebrow")}</p>
          <h2>{selectedProject?.title || L("v43.reports.noProjectTitle")}</h2>
          <Paragraph type="secondary">{L("runtimeV3.reports.canonicalHint")}</Paragraph>
        </div>
        <Space wrap>
          <Segmented
            value={viewMode}
            onChange={(value) => setViewMode(value as ReportViewMode)}
            options={[
              { label: L("v43.reports.viewDossier"), value: "dossier" },
              { label: L("v43.reports.viewRuns"), value: "runs" },
            ]}
          />
          <Segmented
            value={reportLanguage}
            onChange={(value) => setReportLanguage(value as ReportLanguage)}
            aria-label={L("v43.reports.languageLabel")}
            options={[
              { label: L("v43.reports.language.zh-CN"), value: "zh-CN" },
              { label: L("v43.reports.language.en-US"), value: "en-US" },
            ]}
          />
          {dossier ? (
            <Tag color={dossier.status === "complete" ? "green" : dossier.status === "partial" ? "gold" : "default"}>
              {L(`v43.reports.dossierStatus.${dossier.status}`)}
            </Tag>
          ) : null}
        </Space>
      </section>

      {actionError ? (
        <Alert
          className="span-12"
          type="error"
          showIcon
          closable
          title={actionError}
          onClose={() => setActionError("")}
        />
      ) : null}
      {artifactDownload.isError ? (
        <Alert
          className="span-12"
          type="error"
          showIcon
          title={L("v43.reports.evidence.downloadFailed")}
          description={userFacingErrorMessage(artifactDownload.error, L)}
        />
      ) : null}

      {!currentProjectId ? (
        <section className="panel span-12 v43-report-empty">
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("v43.reports.noProjectTitle")}</strong>
                <Text type="secondary">{L("v43.reports.noProjectHint")}</Text>
              </span>
            )}
          />
        </section>
      ) : dossierQuery.isLoading ? (
        <section className="panel span-12">
          <Skeleton active paragraph={{ rows: 8 }} />
        </section>
      ) : dossierQuery.isError ? (
        <Alert
          className="span-12"
          type="error"
          showIcon
          title={L("v43.reports.loadFailed")}
          description={userFacingErrorMessage(dossierQuery.error, L)}
          action={<Button size="small" onClick={() => void dossierQuery.refetch()}>{L("r3.common.retry")}</Button>}
        />
      ) : viewMode === "dossier" && dossier ? (
        <DossierWorkspace
          dossier={dossier}
          reportLanguage={reportLanguage}
          exportBusy={exportBusy}
          onExport={(format) => void exportCurrent("dossier", format)}
          onOpenRun={(runId) => {
            setSelectedRunId(runId);
            setViewMode("runs");
          }}
        />
      ) : (
        <RunReportWorkspace
          runs={runs}
          selectedRun={selectedRun}
          selectedRunId={selectedRunId}
          onSelectRun={setSelectedRunId}
          report={report}
          reportLanguage={reportLanguage}
          reportLoading={reportQuery.isLoading}
          reportError={reportQuery.isError ? userFacingErrorMessage(reportQuery.error, L) : ""}
          retry={() => void reportQuery.refetch()}
          exportBusy={exportBusy}
          onExport={(format) => void exportCurrent("run", format)}
          summaryBlock={summaryBlock}
          onOpenEvidence={setEvidenceId}
          onOpenProcess={() => {
            if (!selectedRunId) return;
            rememberSelectedRun(selectedRunId);
            onOpenWorkspace?.("project_tasks");
          }}
        />
      )}

      <EvidenceDrawer
        open={Boolean(evidenceId)}
        evidenceId={evidenceId}
        detail={report}
        onClose={() => setEvidenceId("")}
        downloadingArtifactId={artifactDownload.isPending ? report?.evidence.find((item) => item.evidence_id === evidenceId)?.artifact_id || "" : ""}
        onDownloadArtifact={(artifactId) => artifactDownload.mutate(artifactId)}
      />
    </div>
  );
}

function DossierWorkspace({
  dossier,
  reportLanguage,
  exportBusy,
  onExport,
  onOpenRun,
}: {
  dossier: ProjectDossierView;
  reportLanguage: ReportLanguage;
  exportBusy: string;
  onExport: (format: ExportFormat) => void;
  onOpenRun: (runId: string) => void;
}) {
  const { L } = useI18n();
  const isEmpty = !dossier.runs.length && !dossier.confirmed_findings.length && !dossier.run_report_ids.length;
  if (isEmpty) {
    return (
      <section className="panel span-12 v43-report-empty">
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={(
            <span>
              <strong>{L("v43.reports.emptyTitle")}</strong>
              <Text type="secondary">{L("v43.reports.emptyHint")}</Text>
            </span>
          )}
        />
      </section>
    );
  }
  const technicalItems = [{
    key: "dossier-technical",
    label: L("v43.reports.runs.technicalDetails"),
    children: (
      <div className="v43-technical-grid">
        <div><span>{L("v43.reports.dossierId")}</span><Text code>{dossier.dossier_id}</Text></div>
        <div><span>{L("v43.reports.configVersion")}</span><Text code>{String(dossier.config_version)}</Text></div>
        <div><span>{L("v43.reports.projectionHash")}</span><Text code>{dossier.projection_sha256}</Text></div>
        <div><span>{L("v43.reports.generatedAt")}</span><Text>{formatTimestamp(dossier.generated_at) || L("runtimeV3.run.notAvailable")}</Text></div>
        <div><span>{L("v43.reports.metricMissing")}</span><Text code>{dossier.missing_report_run_ids.join(", ") || L("v43.reports.reason.none")}</Text></div>
        <div><span>{L("v43.reports.metricPending")}</span><Text code>{dossier.pending_delivery_run_ids.join(", ") || L("v43.reports.reason.none")}</Text></div>
      </div>
    ),
  }];
  return (
    <div className="span-12 v43-dossier-workspace">
      <section className="panel v43-report-summary-card">
        <div className="v43-report-summary-head">
          <div>
            <p className="eyebrow">{L("v43.reports.viewDossier")}</p>
            <h2>{L("v43.reports.dossierTitle")}</h2>
            <Paragraph type="secondary">{L("v43.reports.dossierHint")}</Paragraph>
          </div>
          <Space wrap>
            <Button
              icon={<DownloadOutlined />}
              loading={exportBusy === "dossier:markdown"}
              onClick={() => onExport(MARKDOWN_FORMAT)}
            >
              {L("v43.reports.exportMarkdown")}
            </Button>
            <Button
              loading={exportBusy === "dossier:json"}
              onClick={() => onExport("json")}
            >
              {L("v43.reports.exportJson")}
            </Button>
          </Space>
        </div>
        <div className="v43-metric-grid v43-dossier-metrics">
          <Metric label={L("v43.reports.metricFindings")} value={formatCount(dossier.confirmed_findings.length)} />
          <Metric label={L("v43.reports.metricReports")} value={formatCount(dossier.run_report_ids.length)} />
          <Metric label={L("v43.reports.metricRuns")} value={formatCount(dossier.source_run_ids.length)} />
          <Metric label={L("v43.reports.metricPending")} value={formatCount(dossier.pending_delivery_run_ids.length)} />
          <Metric label={L("v43.reports.metricMissing")} value={formatCount(dossier.missing_report_run_ids.length)} />
        </div>
      </section>
      <Tabs
        className="v43-report-surface-tabs"
        defaultActiveKey="report"
        items={[
          {
            key: "report",
            label: L("v43.reports.surface.report"),
            children: (
              <section className="panel v43-final-report">
                <div className="v43-final-report-body">
                  <ProfessionalReportReader
                    documents={dossier.documents || []}
                    language={reportLanguage}
                  />
                </div>
              </section>
            ),
          },
          {
            key: "structured",
            label: L("v43.reports.surface.structured"),
            children: (
              <div className="v43-report-structured-surface">
                <ReportBlockReader blocks={dossier.blocks} onOpenRun={onOpenRun} />
              </div>
            ),
          },
        ]}
      />
      <section className="panel v43-report-technical-panel">
        <Collapse ghost items={technicalItems} />
      </section>
    </div>
  );
}

function RunReportWorkspace({
  runs,
  selectedRun,
  selectedRunId,
  onSelectRun,
  report,
  reportLanguage,
  reportLoading,
  reportError,
  retry,
  exportBusy,
  onExport,
  summaryBlock,
  onOpenEvidence,
  onOpenProcess,
}: {
  runs: ProductRunBrief[];
  selectedRun: ProductRunBrief | null;
  selectedRunId: string;
  onSelectRun: (runId: string) => void;
  report: RunReportDetailView | null;
  reportLanguage: ReportLanguage;
  reportLoading: boolean;
  reportError: string;
  retry: () => void;
  exportBusy: string;
  onExport: (format: ExportFormat) => void;
  summaryBlock: ReportBlock | null;
  onOpenEvidence: (evidenceId: string) => void;
  onOpenProcess: () => void;
}) {
  const { L } = useI18n();
  const reportMainRef = useRef<HTMLElement | null>(null);
  const shouldScrollReport = useRef(false);
  const alignedSelectedRunId = useRef("");
  const reportPaging = usePaging(
    10,
    (total) => L("v43.reports.runs.pagerTotal", { total }),
    { showSizeChanger: false },
  );
  const {
    clampTo: clampRuns,
    page: reportPage,
    pageSize: reportPageSize,
    pagination: reportPagination,
  } = reportPaging;
  useEffect(() => {
    clampRuns(runs.length);
  }, [clampRuns, runs.length]);
  useEffect(() => {
    if (!selectedRunId || alignedSelectedRunId.current === selectedRunId) return;
    const index = runs.findIndex((run) => run.run_id === selectedRunId);
    if (index < 0) return;
    alignedSelectedRunId.current = selectedRunId;
    const targetPage = Math.floor(index / reportPageSize) + 1;
    if (targetPage !== reportPage) {
      reportPagination.onChange(targetPage, reportPageSize);
    }
  }, [
    reportPage,
    reportPageSize,
    reportPagination.onChange,
    runs,
    selectedRunId,
  ]);
  const visibleRuns = runs.slice(
    (reportPage - 1) * reportPageSize,
    reportPage * reportPageSize,
  );
  const selectReportRun = (runId: string) => {
    shouldScrollReport.current = true;
    onSelectRun(runId);
  };
  useEffect(() => {
    if (!shouldScrollReport.current) return;
    shouldScrollReport.current = false;
    if (!window.matchMedia("(max-width: 1120px)").matches) return;
    window.requestAnimationFrame(() => {
      reportMainRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }, [selectedRunId]);
  if (!runs.length) {
    return (
      <section className="panel span-12 v43-report-empty">
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("v43.reports.runs.empty")} />
      </section>
    );
  }
  const objective = summaryBlock && summaryBlock.block_kind === "run_summary"
    ? summaryBlock.objective
    : selectedRun?.objective || selectedRunId;
  const acceptedResult = verifiedResultFromDeliveryOutcome(report?.delivery_outcome);
  const technicalItems = report ? [{
    key: "run-technical",
    label: L("v43.reports.runs.technicalDetails"),
    children: (
      <div className="v43-report-technical-content">
        <div className="v43-technical-grid">
          <div><span>{L("v43.reports.runs.sourceRevision")}</span><Text code>{String(report.source_revision)}</Text></div>
          <div><span>{L("v43.reports.runs.sourceSha")}</span><Text code>{report.source_sha256 || L("runtimeV3.run.notAvailable")}</Text></div>
          <div><span>{L("v43.reports.runs.contentSha")}</span><Text code>{report.content_sha256 || L("runtimeV3.run.notAvailable")}</Text></div>
          <div><span>{L("v43.reports.runs.projectionSha")}</span><Text code>{report.projection_sha256}</Text></div>
          <div><span>{L("v43.reports.runs.generatedAt")}</span><Text>{formatTimestamp(report.generated_at) || L("runtimeV3.run.notAvailable")}</Text></div>
          <div><span>{L("v43.reports.export.filename")}</span><Text code>{report.report_id}</Text></div>
        </div>
        {report.canonical_markdown ? (
          <Collapse
            ghost
            size="small"
            items={[{
              key: "canonical-audit-markdown",
              label: L("v43.reports.runs.canonicalAudit"),
              children: (
                <div className="report-markdown v43-source-audit-markdown">
                  <Text type="secondary">{L("v43.reports.runs.canonicalAuditHint")}</Text>
                  <ReactMarkdown remarkPlugins={[remarkGfm]}>
                    {report.canonical_markdown}
                  </ReactMarkdown>
                </div>
              ),
            }]}
          />
        ) : null}
      </div>
    ),
  }] : [];
  return (
    <div className="span-12 v43-run-report-layout">
      <aside className="panel v43-run-report-list">
        <p className="eyebrow">{L("v43.reports.viewRuns")}</p>
        <h2>{L("v43.reports.runs.title")}</h2>
        <Paragraph type="secondary">{L("v43.reports.runs.hint")}</Paragraph>
        <div className="v43-run-report-list-items">
          {visibleRuns.map((run) => (
            <button
              type="button"
              key={run.run_id}
              className={`v43-run-report-item${run.run_id === selectedRunId ? " selected" : ""}`}
              onClick={() => selectReportRun(run.run_id)}
            >
              <div className="v43-tag-row">
                <Tag color={statusTone(run.status)}>{runtimeV3StatusLabel(L, run.status)}</Tag>
                <Tag color={reportStatusTone(run.report_status)}>
                  {runtimeV3ReportStatusLabel(L, run.report_status)}
                </Tag>
              </div>
              <strong>{run.title || run.objective || run.run_id}</strong>
              <Text type="secondary">
                {runtimeV3TaskTypeLabel(L, run.task_type)} · {L("runtimeV3.runs.evidenceCount", { count: run.evidence_count })}
              </Text>
              <Text code>{run.run_id}</Text>
            </button>
          ))}
        </div>
        {runs.length > reportPageSize ? (
          <div className="v43-run-report-pager">
            <Pagination
              {...reportPagination}
              size="small"
              total={runs.length}
            />
          </div>
        ) : null}
      </aside>
      <section className="v43-run-report-main" ref={reportMainRef}>
        {!selectedRunId ? (
          <div className="panel v43-report-empty"><Empty description={L("v43.reports.runs.selectHint")} /></div>
        ) : reportLoading ? (
          <div className="panel"><Skeleton active paragraph={{ rows: 10 }} /></div>
        ) : reportError ? (
          <Alert
            type="error"
            showIcon
            title={L("v43.reports.loadFailed")}
            description={reportError}
            action={<Button size="small" onClick={retry}>{L("r3.common.retry")}</Button>}
          />
        ) : report ? (
          <>
            <section className="panel v43-report-summary-card">
              <div className="v43-report-summary-head">
                <div>
                  <p className="eyebrow">{L("v43.reports.viewRuns")}</p>
                  <h2>{objective}</h2>
                  <Space wrap>
                    <Tag color={statusTone(selectedRun?.status || "")}>{runtimeV3StatusLabel(L, selectedRun?.status || "")}</Tag>
                    <Tag color={reportStatusTone(report.status)}>
                      {runtimeV3ReportStatusLabel(L, report.status)}
                    </Tag>
                    <Text code>{report.run_id}</Text>
                  </Space>
                </div>
                <Space wrap>
                  <Button
                    icon={<DownloadOutlined />}
                    loading={exportBusy === "run:markdown"}
                    onClick={() => onExport(MARKDOWN_FORMAT)}
                  >
                    {L("v43.reports.exportMarkdown")}
                  </Button>
                  <Button loading={exportBusy === "run:json"} onClick={() => onExport("json")}>
                    {L("v43.reports.exportJson")}
                  </Button>
                  <Button onClick={onOpenProcess}>{L("v43.reports.run.openProcess")}</Button>
                </Space>
              </div>
            </section>
            <Tabs
              className="v43-report-surface-tabs"
              defaultActiveKey="report"
              items={[
                {
                  key: "report",
                  label: L("v43.reports.surface.report"),
                  children: (
                    <section className="panel v43-final-report">
                      <div className="v43-final-report-body">
                        <ProfessionalReportReader
                          documents={report.documents || []}
                          language={reportLanguage}
                        />
                      </div>
                    </section>
                  ),
                },
                {
                  key: "structured",
                  label: L("v43.reports.surface.structured"),
                  children: (
                    <div className="v43-report-structured-surface">
                      <ReportBlockReader
                        blocks={report.blocks}
                        onOpenEvidence={onOpenEvidence}
                        acceptedResult={acceptedResult}
                      />
                    </div>
                  ),
                },
              ]}
            />
            {technicalItems.length ? (
              <section className="panel v43-report-technical-panel">
                <Collapse ghost items={technicalItems} />
              </section>
            ) : null}
          </>
        ) : (
          <div className="panel v43-report-empty"><Empty description={L("v43.reports.runs.selectHint")} /></div>
        )}
      </section>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="v43-metric">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

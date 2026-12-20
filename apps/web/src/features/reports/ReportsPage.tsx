import { DownloadOutlined, FolderOpenOutlined, LinkOutlined, ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Descriptions, Empty, Segmented, Select, Skeleton, Space, Table, Tag, Typography } from "antd";
import type { ColumnsType } from "antd/es/table";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../../api";
import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { RuntimeV3RunPanel } from "../../components/runtime-v3-run-panel";
import { WorkspaceOverview } from "../../components/product-workspace";
import {
  formatRuntimeV3Bytes,
  runtimeV3StatusLabel,
} from "../../components/runtime-v3-format";
import { useI18n, type Localizer } from "../../i18n";
import { rememberSelectedRun } from "../../product/handoff";
import { formatCount } from "../../product/number-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { usePaging } from "../../product/table-paging";
import { formatTimestamp } from "../../product/time-format";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  ProductDeliveryOutcome,
  ProductFinding,
  ProductReadModel,
  ProductRunBrief,
} from "../../types/product-v3";
import type { RuntimeV3RunViewModel } from "../../types";

const { Paragraph, Text } = Typography;

type ReportsPageProps = {
  currentProjectId?: string;
  onSelectProject?: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
};

type ReportViewMode = "dossier" | "run";

function displayTime(L: Localizer, value: string | null | undefined): string {
  return value ? formatTimestamp(value) : L("r4.common.notAvailable");
}

function dossierTone(status: string): string {
  if (status === "complete") return "green";
  if (status === "partial") return "gold";
  return "default";
}

function dossierLabel(L: Localizer, status: string): string {
  const key = `r4.reports.dossierStatus.${status}`;
  const label = L(key);
  return label === key ? status || L("r4.common.notAvailable") : label;
}

function verdictColor(status: string): string {
  if (status === "accepted") return "green";
  if (status === "rejected") return "red";
  if (status === "inconclusive") return "gold";
  if (status === "pending") return "blue";
  return "default";
}

function deliveryColor(status: string): string {
  if (status === "accepted") return "green";
  if (status === "rejected") return "red";
  if (status === "pending") return "blue";
  if (status === "unknown" || status === "unverified") return "gold";
  return "default";
}

function downloadText(filename: string, text: string, mediaType: string): void {
  if (typeof window === "undefined") return;
  const blob = new Blob([text], { type: mediaType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function buildDossierMarkdown(
  L: Localizer,
  projectTitle: string,
  model: ProductReadModel,
): string {
  const lines = [
    `# ${projectTitle || model.project_id} — ${L("r4.reports.viewDossier")}`,
    "",
    `- ${L("r4.reports.dossierId")}: ${model.dossier.dossier_id}`,
    `- ${L("r4.reports.dossierStatus")}: ${dossierLabel(L, model.dossier.status)}`,
    `- ${L("r4.reports.generatedAt")}: ${model.dossier.generated_at || L("r4.common.notAvailable")}`,
    `- ${L("r4.reports.projectionHash")}: ${model.dossier.projection_sha256}`,
    `- ${L("r4.reports.confirmedFindings")}: ${model.findings.length}`,
    `- ${L("r4.reports.runReports")}: ${model.dossier.run_report_ids.length}`,
    `- ${L("r4.reports.missingReports")}: ${model.dossier.missing_report_run_ids.length}`,
    `- ${L("r4.reports.pendingDeliveries")}: ${model.dossier.pending_delivery_run_ids.length}`,
    "",
  ];
  for (const finding of model.findings) {
    lines.push(
      `## ${finding.title || finding.finding_id}`,
      "",
      finding.summary || "",
      `- Run: ${finding.run_id}`,
      `- Evidence: ${finding.evidence_ids.join(", ") || "-"}`,
      `- Verdict: ${finding.verdict_ids.join(", ") || "-"}`,
      "",
    );
  }
  for (const outcome of model.delivery_outcomes) {
    lines.push(
      `## Delivery ${outcome.run_id}`,
      "",
      `- ${L("r4.reports.deliveryStatus")}: ${outcome.status}`,
      `- ${L("r4.reports.deliveryMode")}: ${outcome.delivery_mode}`,
      `- ${L("r4.reports.deliveryAdapter")}: ${outcome.adapter_id || "-"}`,
      `- ${L("r4.reports.deliverySubmission")}: ${outcome.submission_id || "-"}`,
      `- ${L("r4.reports.deliveryScore")}: ${outcome.score === null ? "-" : String(outcome.score)}`,
      `- ${L("r4.reports.deliveryMessage")}: ${outcome.evaluator_message || "-"}`,
      "",
    );
  }
  return lines.join("\n");
}

export function ReportsPage({
  currentProjectId = "",
  onSelectProject,
  onOpenWorkspace,
}: ReportsPageProps) {
  const { L } = useI18n();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const selectedProject = projects.find((item) => item.project_id === currentProjectId) || null;
  const [viewMode, setViewMode] = useState<ReportViewMode>("dossier");
  const [selectedFindingId, setSelectedFindingId] = useState("");
  const [selectedRunId, setSelectedRunId] = useState("");
  const findingsPaging = usePaging(8, (total) => L("r4.common.total", { total }));

  const readModelQuery = useQuery({
    queryKey: productQueryKeys.readModel(currentProjectId),
    queryFn: () => productApi.getProjectReadModel(currentProjectId),
    enabled: Boolean(currentProjectId),
    refetchInterval: 8000,
  });
  const readModel = readModelQuery.data;
  const runs = useMemo<ProductRunBrief[]>(() => readModel?.runs || [], [readModel?.runs]);
  const findings = useMemo<ProductFinding[]>(() => readModel?.findings || [], [readModel?.findings]);
  const defaultRunId = useMemo(() => {
    const preferred = runs.find((run) => run.report_status === "final") || runs[0];
    return preferred?.run_id || "";
  }, [runs]);

  useEffect(() => {
    if (!selectedRunId || !runs.some((run) => run.run_id === selectedRunId)) {
      setSelectedRunId(defaultRunId);
    }
  }, [defaultRunId, runs, selectedRunId]);
  useEffect(() => {
    if (selectedFindingId && !findings.some((finding) => finding.record_id === selectedFindingId)) {
      setSelectedFindingId("");
    }
  }, [findings, selectedFindingId]);
  useEffect(() => {
    findingsPaging.clampTo(findings.length);
  }, [findings.length, findingsPaging.clampTo]);

  const selectedFinding = findings.find((item) => item.record_id === selectedFindingId) || findings[0] || null;
  const proofRunQuery = useQuery({
    queryKey: ["runtime-v3-run-view", selectedFinding?.run_id || "", "proof"],
    queryFn: () => api.runtimeV3Run(selectedFinding?.run_id || "") as Promise<RuntimeV3RunViewModel>,
    enabled: viewMode === "dossier" && Boolean(selectedFinding?.run_id),
    retry: false,
  });
  const artifactDownload = useMutation({
    mutationFn: ({ runId, artifactId }: { runId: string; artifactId: string }) =>
      api.downloadRuntimeV3Artifact(runId, artifactId),
  });

  const evidenceTotal = runs.reduce((total, run) => total + Number(run.evidence_count || 0), 0);
  const finalReports = runs.filter((run) => run.report_status === "final").length;
  const refresh = () => {
    void projectsQuery.refetch();
    void readModelQuery.refetch();
  };
  const openSourceRun = (runId: string) => {
    if (!runId) return;
    rememberSelectedRun(runId);
    onOpenWorkspace?.("project_tasks");
  };
  const exportDossier = () => {
    if (!readModel) return;
    downloadText(
      `${readModel.project_id}-dossier.md`,
      buildDossierMarkdown(L, selectedProject?.title || currentProjectId, readModel),
      "text/markdown;charset=utf-8",
    );
  };

  const findingColumns: ColumnsType<ProductFinding> = [
    {
      title: L("r4.reports.confirmedFindings"),
      key: "finding",
      render: (_, item) => (
        <div className="r4-finding-table-cell">
          <Text strong>{item.title || L("runtimeV3.run.findingFallback")}</Text>
          <Text type="secondary" className="r4-breakable">{item.summary || item.finding_id}</Text>
        </div>
      ),
    },
    {
      title: L("r4.reports.sourceRuns"),
      key: "run",
      width: 180,
      render: (_, item) => <Text code className="r4-breakable">{item.run_id}</Text>,
    },
    {
      title: L("r4.reports.evidence"),
      key: "evidence",
      width: 110,
      render: (_, item) => <Tag color="green">{item.evidence_ids.length}</Tag>,
    },
    {
      title: L("r4.reports.verdict"),
      key: "verdict",
      width: 110,
      render: (_, item) => <Tag color="blue">{item.verdict_ids.length}</Tag>,
    },
    {
      title: L("r4.reports.generatedAt"),
      key: "created",
      width: 160,
      render: (_, item) => displayTime(L, item.created_at),
    },
  ];

  const proof = proofRunQuery.data || null;
  const proofVerdicts = proof && selectedFinding
    ? proof.verdicts.filter(
      (verdict) =>
        verdict.canonical_finding_id === selectedFinding.finding_id
        || selectedFinding.verdict_ids.includes(verdict.verdict_id),
    )
    : [];
  const proofClaims = proof
    ? proof.claims.filter((claim) => proofVerdicts.some((verdict) => verdict.claim_id === claim.claim_id))
    : [];
  const proofEvidence = proof && selectedFinding
    ? proof.evidence.filter(
      (item) =>
        selectedFinding.evidence_ids.includes(item.evidence_id)
        || proofVerdicts.some((verdict) => verdict.evidence_ids.includes(item.evidence_id))
        || proofClaims.some((claim) => claim.evidence_ids.includes(item.evidence_id)),
    )
    : [];
  const proofArtifacts = proof
    ? proof.artifacts.filter((artifact) => proofEvidence.some((item) => item.artifact_id === artifact.artifact_id))
    : [];
  const dossier = readModel?.dossier || null;

  return (
    <div className="span-12 runtime-v3-page-stack r4-page r4-reports-page">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.reports.eyebrow")}
        title={L("runtimeV3.reports.title")}
        description={L("runtimeV3.reports.description")}
        metrics={[
          { label: L("runtimeV3.runs.total"), value: readModel ? formatCount(runs.length) : "—" },
          { label: L("r4.reports.confirmedFindings"), value: readModel ? formatCount(findings.length) : "—" },
          { label: L("r4.reports.runReports"), value: readModel ? formatCount(finalReports) : "—" },
          { label: L("runtimeV3.runs.evidence"), value: readModel ? formatCount(evidenceTotal) : "—" },
        ]}
        actions={(
          <Space wrap>
            <Segmented
              value={viewMode}
              onChange={(value) => setViewMode(String(value) as ReportViewMode)}
              options={[
                { value: "dossier", label: L("r4.reports.viewDossier") },
                { value: "run", label: L("r4.reports.viewRun") },
              ]}
            />
            <Button icon={<ReloadOutlined />} loading={readModelQuery.isFetching} onClick={refresh}>
              {L("r4.common.refresh")}
            </Button>
            <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("project_tasks")}>
              {L("r4.common.openProjectTasks")}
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

      {!currentProjectId ? (
        <section className="panel span-12">
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L("r4.assets.noProjectHint")}
          />
        </section>
      ) : readModelQuery.isLoading ? (
        <section className="panel span-12">
          <Skeleton active paragraph={{ rows: 8 }} />
        </section>
      ) : readModelQuery.isError ? (
        <section className="panel span-12">
          <Alert
            type="error"
            showIcon
            message={L("r4.assets.loadFailed")}
            description={(readModelQuery.error as Error)?.message}
            action={<Button size="small" onClick={() => void readModelQuery.refetch()}>{L("r4.common.retry")}</Button>}
          />
        </section>
      ) : viewMode === "run" ? (
        <>
          {runs.length ? (
            <section className="panel span-12 r4-run-report-selector">
              <Space wrap size={[10, 10]}>
                <Text strong>{L("r4.reports.selectRun")}</Text>
                <Select
                  showSearch
                  optionFilterProp="label"
                  value={selectedRunId || undefined}
                  placeholder={L("r4.reports.selectRun")}
                  onChange={(value) => setSelectedRunId(String(value))}
                  options={runs.map((run) => ({
                    value: run.run_id,
                    label: `${run.run_id} · ${runtimeV3StatusLabel(L, run.status)} · ${run.objective.slice(0, 48)}`,
                  }))}
                />
                {selectedRunId ? (
                  <Button icon={<LinkOutlined />} onClick={() => openSourceRun(selectedRunId)}>
                    {L("r4.reports.openSourceRun")}
                  </Button>
                ) : null}
              </Space>
            </section>
          ) : null}
          {selectedRunId ? (
            <RuntimeV3RunPanel runId={selectedRunId} />
          ) : (
            <section className="panel span-12">
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description={L("r4.reports.noRunReport")}
              />
            </section>
          )}
        </>
      ) : !readModel || !dossier || (
        dossier.status === "empty"
        && !findings.length
        && !readModel.delivery_outcomes.length
      ) ? (
        <section className="panel span-12">
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("r4.reports.dossierEmpty")}</strong>
                <Text type="secondary">{L("r4.reports.dossierEmptyHint")}</Text>
              </span>
            )}
          />
        </section>
      ) : (
        <>
          <section className="panel span-12 r4-dossier-summary">
            <div className="runtime-v3-section-head-row">
              <div>
                <p className="eyebrow">{L("r4.reports.viewDossier")}</p>
                <h2>{selectedProject?.title || currentProjectId}</h2>
              </div>
              <Space wrap>
                <Button icon={<DownloadOutlined />} onClick={exportDossier}>
                  {L("r4.reports.downloadDossier")}
                </Button>
                <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("project_tasks")}>
                  {L("r4.common.openProjectTasks")}
                </Button>
              </Space>
            </div>
            <Descriptions
              size="small"
              bordered
              column={{ xs: 1, sm: 2, lg: 3 }}
              items={[
                {
                  key: "status",
                  label: L("r4.reports.dossierStatus"),
                  children: <Tag color={dossierTone(dossier.status)}>{dossierLabel(L, dossier.status)}</Tag>,
                },
                { key: "id", label: L("r4.reports.dossierId"), children: <Text code>{dossier.dossier_id}</Text> },
                { key: "generated", label: L("r4.reports.generatedAt"), children: displayTime(L, dossier.generated_at) },
                { key: "projection", label: L("r4.reports.projectionHash"), children: <Text code>{dossier.projection_sha256}</Text> },
                { key: "findings", label: L("r4.reports.confirmedFindings"), children: formatCount(findings.length) },
                { key: "reports", label: L("r4.reports.runReports"), children: formatCount(dossier.run_report_ids.length) },
                { key: "missing", label: L("r4.reports.missingReports"), children: formatCount(dossier.missing_report_run_ids.length) },
                { key: "pending", label: L("r4.reports.pendingDeliveries"), children: formatCount(dossier.pending_delivery_run_ids.length) },
                { key: "surface", label: L("r4.reports.observedSurface"), children: formatCount(dossier.observed_surface_count) },
              ]}
            />
          </section>

          <section className="panel span-12 r4-dossier-findings">
            <div className="runtime-v3-section-head-row">
              <div>
                <p className="eyebrow">{L("r4.reports.confirmedFindings")}</p>
                <h2>{L("r4.reports.confirmedFindings")}</h2>
              </div>
              <Text type="secondary">{L("r4.reports.proofChainHint")}</Text>
            </div>
            {findings.length ? (
              <Table<ProductFinding>
                rowKey="record_id"
                size="small"
                columns={findingColumns}
                dataSource={findings}
                pagination={findingsPaging.pagination}
                scroll={{ x: 840 }}
                rowClassName={(item) => item.record_id === selectedFinding?.record_id ? "r4-finding-row selected" : "r4-finding-row"}
                onRow={(item) => ({ onClick: () => setSelectedFindingId(item.record_id) })}
              />
            ) : (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r4.reports.noFindings")} />
            )}
          </section>

          <section className="panel span-12 r4-proof-panel">
            <div className="runtime-v3-section-head-row">
              <div>
                <p className="eyebrow">{L("r4.reports.proofChainTitle")}</p>
                <h2>{L("r4.reports.proofChainTitle")}</h2>
              </div>
              <Text type="secondary">{L("r4.reports.proofChainHint")}</Text>
            </div>
            {!selectedFinding ? (
              <Text type="secondary">{L("r4.reports.selectFinding")}</Text>
            ) : proofRunQuery.isLoading ? (
              <Skeleton active paragraph={{ rows: 4 }} />
            ) : proofRunQuery.isError || !proof ? (
              <Alert type="warning" showIcon message={L("r4.reports.proofFailed")} />
            ) : (
              <>
                <div className="r4-proof-finding-head">
                  <Text strong>{selectedFinding.title || L("runtimeV3.run.findingFallback")}</Text>
                  <Space wrap size={[6, 6]}>
                    <Text code>{selectedFinding.finding_id}</Text>
                    <Button size="small" icon={<LinkOutlined />} onClick={() => openSourceRun(selectedFinding.run_id)}>
                      {L("r4.reports.openSourceRun")}
                    </Button>
                  </Space>
                </div>
                {artifactDownload.isError ? (
                  <Alert type="error" showIcon message={(artifactDownload.error as Error)?.message || L("generated.actionFailed")} />
                ) : null}
                <div className="r4-proof-chain">
                  <section className="r4-proof-column">
                    <Text strong>{L("r4.reports.verdict")}</Text>
                    {proofVerdicts.length ? proofVerdicts.map((verdict) => (
                      <article className="r4-proof-card" key={verdict.verdict_id}>
                        <Space wrap size={[4, 4]}>
                          <Tag color={verdictColor(verdict.status)}>{verdict.status}</Tag>
                          <Text code>{verdict.verdict_id}</Text>
                        </Space>
                        <Text type="secondary">{verdict.reason || L("r4.common.notAvailable")}</Text>
                      </article>
                    )) : <Text type="secondary">{L("r4.reports.noVerdict")}</Text>}
                  </section>
                  <section className="r4-proof-column">
                    <Text strong>{L("r4.reports.claim")}</Text>
                    {proofClaims.length ? proofClaims.map((claim) => (
                      <article className="r4-proof-card" key={claim.claim_id}>
                        <Text code>{claim.claim_id}</Text>
                        <Text strong>#{claim.step}</Text>
                        <Paragraph ellipsis={{ rows: 3 }}>{claim.summary || L("r4.common.notAvailable")}</Paragraph>
                      </article>
                    )) : <Text type="secondary">{L("r4.reports.noClaim")}</Text>}
                  </section>
                  <section className="r4-proof-column">
                    <Text strong>{L("r4.reports.evidence")}</Text>
                    {proofEvidence.length ? proofEvidence.map((item) => (
                      <article className="r4-proof-card" key={item.evidence_id}>
                        <Space wrap size={[4, 4]}>
                          <Tag>{item.kind}</Tag>
                          <Text code>{item.evidence_id}</Text>
                        </Space>
                        <Text type="secondary" className="r4-breakable">{item.target || L("r4.common.notAvailable")}</Text>
                        {item.summary ? <Paragraph ellipsis={{ rows: 2 }}>{item.summary}</Paragraph> : null}
                      </article>
                    )) : <Text type="secondary">{L("r4.reports.noEvidence")}</Text>}
                  </section>
                  <section className="r4-proof-column">
                    <Text strong>{L("r4.reports.artifact")}</Text>
                    {proofArtifacts.length ? proofArtifacts.map((artifact) => (
                      <article className="r4-proof-card" key={artifact.artifact_id}>
                        <Text code className="r4-breakable">{artifact.artifact_id}</Text>
                        <Text type="secondary">{artifact.media_type} · {formatRuntimeV3Bytes(artifact.size)}</Text>
                        <Text type="secondary" className="r4-breakable">sha256: {artifact.sha256.slice(0, 20)}…</Text>
                        <Button
                          size="small"
                          icon={<DownloadOutlined />}
                          loading={artifactDownload.isPending}
                          onClick={() => {
                            if (!selectedFinding) return;
                            artifactDownload.mutate({
                              runId: selectedFinding.run_id,
                              artifactId: artifact.artifact_id,
                            });
                          }}
                        >
                          {L("runtimeV3.run.artifactDownload")}
                        </Button>
                      </article>
                    )) : <Text type="secondary">{L("r4.reports.noArtifact")}</Text>}
                  </section>
                </div>
              </>
            )}
          </section>

          <section className="panel span-12 r4-delivery-panel">
            <div className="runtime-v3-section-head-row">
              <div>
                <p className="eyebrow">{L("r4.reports.deliveryTitle")}</p>
                <h2>{L("r4.reports.deliveryTitle")}</h2>
              </div>
            </div>
            {readModel.delivery_outcomes.length ? (
              <div className="r4-delivery-list">
                {readModel.delivery_outcomes.map((outcome: ProductDeliveryOutcome) => (
                  <article className="r4-delivery-card" key={`${outcome.run_id}-${outcome.sequence}`}>
                    <div className="r4-finding-card-head">
                      <Space wrap size={[6, 6]}>
                        <Tag color={deliveryColor(outcome.status)}>{outcome.status}</Tag>
                        <Text code>{outcome.run_id}</Text>
                        <Tag>{outcome.delivery_mode}</Tag>
                        {outcome.adapter_id ? <Tag>{outcome.adapter_id}</Tag> : null}
                      </Space>
                    </div>
                    <Descriptions
                      size="small"
                      column={{ xs: 1, sm: 2, lg: 3 }}
                      items={[
                        { key: "submission", label: L("r4.reports.deliverySubmission"), children: outcome.submission_id || L("r4.common.notAvailable") },
                        { key: "score", label: L("r4.reports.deliveryScore"), children: outcome.score === null ? L("r4.common.notAvailable") : String(outcome.score) },
                        { key: "answer", label: L("r4.reports.deliveryAnswerHash"), children: outcome.answer_present && outcome.answer_sha256 ? `${outcome.answer_sha256.slice(0, 16)}…` : L("r4.common.notAvailable") },
                        { key: "message", label: L("r4.reports.deliveryMessage"), children: outcome.evaluator_message || L("r4.common.notAvailable"), span: 3 },
                      ]}
                    />
                  </article>
                ))}
              </div>
            ) : (
              <Text type="secondary">{L("r4.reports.noDeliveries")}</Text>
            )}
          </section>
        </>
      )}
    </div>
  );
}

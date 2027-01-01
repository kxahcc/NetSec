import {
  CheckCircleOutlined,
  ClockCircleOutlined,
  DownloadOutlined,
  EyeOutlined,
} from "@ant-design/icons";
import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Empty,
  Skeleton,
  Tag,
  Tabs,
  Typography,
} from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";

import { api, streamRuntimeV3Events } from "../api";
import { useI18n } from "../i18n";
import { productApi } from "../product/product-api";
import { productQueryKeys } from "../product/product-query-keys";
import { formatTimestamp } from "../product/time-format";
import type { RuntimeV3Artifact, RuntimeV3RunViewModel } from "../types";
import { actorLabel } from "./agent-conversation-labels";
import { ArtifactPreviewDrawer } from "./artifact-preview-drawer";
import { EvidenceDrawer } from "./evidence-drawer";
import { MarkdownExcerpt } from "./markdown-view";
import { RuntimeV3RunControls } from "./runtime-v3-run-controls";
import { TaskSolvingPanel } from "./task-solving-panel";
import { RunCapabilityResultsPanel } from "./capability-results-workspace";
import { ProductRunProvenance } from "./product-run-provenance";
import { RuntimeV3WorkspaceSyncPanel } from "./runtime-v3-workspace-sync-panel";
import { PagedItems } from "./paged-items";
import { ProfessionalReportReader } from "./professional-report-reader";
import { ReadableExcerpt } from "./readable-excerpt";
import { VerifiedFindingCard } from "./verified-finding-card";
import {
  VerifiedResultPanel,
  verifiedResultFromDeliveryOutcome,
  type VerifiedResultModel,
} from "./verified-result-panel";
import {
  formatRuntimeV3Bytes,
  formatRuntimeV3Cost,
  runtimeV3ApprovalStatusLabel,
  runtimeV3ApprovalTone,
  runtimeV3ActionKindLabel,
  runtimeV3ActionStatusLabel,
  runtimeV3CachePercent,
  runtimeV3EvaluatorStatusLabel,
  runtimeV3EvaluatorTone,
  runtimeV3EventLabel,
  runtimeV3MediaTypeLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3ObservationStatusLabel,
  runtimeV3ObservationStatusTone,
  runtimeV3ObservationSummary,
  runtimeV3ObservationTrustLabel,
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3RiskLabel,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
  runtimeV3UserTarget,
  runtimeV3VerdictStatusLabel,
} from "./runtime-v3-format";

const { Text } = Typography;

function EmptyBlock({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="runtime-v3-empty-block">
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={(
          <span>
            <strong>{title}</strong>
            {hint ? <Text type="secondary">{hint}</Text> : null}
          </span>
        )}
      />
    </div>
  );
}

export function RuntimeV3RunPanel({ runId }: { runId: string }) {
  const { L, locale } = useI18n();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState("findings");
  const [evidenceId, setEvidenceId] = useState("");
  const [previewArtifact, setPreviewArtifact] = useState<RuntimeV3Artifact | null>(null);
  const [reportLanguage, setReportLanguage] = useState<"zh-CN" | "en-US">(locale);
  const query = useQuery({
    queryKey: ["runtime-v3-run-view", runId, locale],
    queryFn: () => api.runtimeV3Run(runId, locale) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: (currentQuery) =>
      ["planned", "running", "paused"].includes(String(currentQuery.state.data?.summary.status || ""))
        ? 2500
        : false,
    refetchIntervalInBackground: true,
  });
  useEffect(() => {
    setActiveTab("findings");
    setEvidenceId("");
  }, [runId]);
  useEffect(() => {
    setReportLanguage(locale);
  }, [locale, runId]);
  useEffect(() => {
    const status = query.data?.summary.status;
    if (!runId || !query.data || !status || !["planned", "running", "paused"].includes(status)) return undefined;
    const controller = new AbortController();
    void streamRuntimeV3Events(
      runId,
      query.data.summary.revision,
      () => {
        void queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view", runId] });
      },
      controller.signal,
    );
    return () => controller.abort();
  }, [query.data?.summary.status, queryClient, runId]);
  const approval = useMutation({
    mutationFn: async ({ approvalId, approved }: { approvalId: string; approved: boolean }) =>
      api.decideRuntimeV3Approval(runId, approvalId, approved),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view", runId] });
    },
  });
  const artifactDownload = useMutation({
    mutationFn: (artifactId: string) =>
      api.downloadRuntimeV3Artifact(runId, artifactId),
  });
  const reportProjectId = query.data?.summary.project_id || "";
  const reportDetailQuery = useQuery({
    queryKey: productQueryKeys.reportDetail(reportProjectId, runId, locale),
    queryFn: () => productApi.getRunReportDetail(reportProjectId, runId, locale),
    enabled: Boolean(reportProjectId),
    retry: false,
  });

  if (!runId) return null;
  if (query.isLoading) {
    return (
      <section className="panel runtime-v3-run-panel">
        <div className="runtime-v3-run-loading">
          <Skeleton active paragraph={{ rows: 8 }} />
          <Text type="secondary">{L("runtimeV3.run.loading")}</Text>
        </div>
      </section>
    );
  }
  if (query.isError || !query.data) {
    return (
      <section className="panel runtime-v3-run-panel">
        <Alert
          type="warning"
          showIcon
          title={L("runtimeV3.run.unavailable")}
          description={L("runtimeV3.run.unavailableHint")}
        />
      </section>
    );
  }

  const view = query.data;
  const summary = view.summary;
  const reportDetail = reportDetailQuery.data || null;
  const verifiedResult: VerifiedResultModel | null = (
    verifiedResultFromDeliveryOutcome(reportDetail?.delivery_outcome)
    || (
      summary.accepted_result_present && summary.accepted_result
        ? {
            value: summary.accepted_result,
            sha256: summary.accepted_result_sha256,
            source: summary.accepted_result_source,
            sequence: summary.accepted_result_sequence,
            submissionId: reportDetail?.delivery_outcome?.submission_id,
          }
        : null
    )
  );
  const readableDocuments = reportDetail?.documents || [];
  const hasReadableReport = readableDocuments.length > 0 && view.report.status === "final";
  const pendingApprovals = view.approvals.filter((item) => item.status === "pending");
  const promptTokens = Number(summary.prompt_tokens || 0);
  const cachedTokens = Number(summary.cached_prompt_tokens || 0);
  const measuredCacheRate = view.harness_metrics?.cache?.overall_cache_hit_rate;
  const cacheRate = measuredCacheRate !== null && measuredCacheRate !== undefined
    ? Math.round(measuredCacheRate * 1000) / 10
    : runtimeV3CachePercent(promptTokens, cachedTokens, summary.cache_hit_rate);
  const cacheSamples = view.harness_metrics?.cache?.measured_samples;
  const hasCacheSample = cacheSamples === undefined ? promptTokens > 0 : cacheSamples > 0;
  const findings = view.findings;
  const verdictsByFinding = new Map<string, string[]>();
  view.verdicts.forEach((verdict) => {
    if (!verdict.canonical_finding_id) return;
    const rows = verdictsByFinding.get(verdict.canonical_finding_id) || [];
    rows.push(runtimeV3VerdictStatusLabel(L, verdict.status));
    verdictsByFinding.set(verdict.canonical_finding_id, rows);
  });

  const metricRows = [
    {
      key: "status",
      label: L("runtimeV3.run.metricStatus"),
      value: (
        <Tag color={runtimeV3StatusTone(summary.status)}>
          {runtimeV3StatusLabel(L, summary.status)}
        </Tag>
      ),
    },
    {
      key: "type",
      label: L("runtimeV3.run.metricType"),
      value: runtimeV3TaskTypeLabel(L, summary.task_type),
    },
    {
      key: "turns",
      label: L("runtimeV3.run.metricTurns"),
      value: summary.turn_count,
    },
    {
      key: "evidence",
      label: L("runtimeV3.run.metricEvidence"),
      value: summary.evidence_count,
    },
    {
      key: "findings",
      label: L("runtimeV3.run.metricFindings"),
      value: findings.length,
    },
    {
      key: "report",
      label: L("runtimeV3.run.metricReport"),
      value: (
        <Tag color={runtimeV3ReportStatusTone(view.report.status)}>
          {runtimeV3ReportStatusLabel(L, view.report.status)}
        </Tag>
      ),
    },
    {
      key: "cache",
      label: L("runtimeV3.run.metricCache"),
      value: hasCacheSample ? `${cacheRate}%` : L("runtimeV3.run.notAvailable"),
    },
    {
      key: "cost",
      label: L("runtimeV3.run.metricCost"),
      value: Number(summary.model_calls || 0) > 0
        ? formatRuntimeV3Cost(Number(summary.estimated_cost_usd || 0))
        : L("runtimeV3.run.notAvailable"),
    },
  ];

  const tabs = [
    {
      key: "findings",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabFindings"), count: findings.length }),
      children: (
        <div className="runtime-v3-verified-findings-stack">
          {verifiedResult && findings.length !== 1 ? (
            <VerifiedResultPanel result={verifiedResult} />
          ) : null}
          {findings.length ? (
            <PagedItems
              items={view.findings}
              pageSize={4}
              className="runtime-v3-verified-findings"
              pagerClassName="product-list-pager"
              resetKey={runId}
              getKey={(finding) => finding.finding_id}
              renderItem={(finding) => (
                <VerifiedFindingCard
                  finding={{
                    findingId: finding.finding_id,
                    title: finding.title,
                    summary: finding.summary,
                    evidenceIds: finding.evidence_ids,
                    evidenceItems: finding.evidence_ids.map((evidenceId) => {
                      const evidence = view.evidence.find((item) => item.evidence_id === evidenceId);
                      return {
                        evidenceId,
                        kind: evidence?.kind,
                        label: evidence?.kind
                          ? runtimeV3ObservationKindLabel(L, evidence.kind)
                          : L("runtimeV3.run.observationsTitle"),
                        summary: evidence?.summary,
                        actionSummary: evidence?.action_summary,
                        target: evidence?.target,
                      };
                    }),
                    verdictLabels: verdictsByFinding.get(finding.finding_id) || [],
                    verdictCount: (verdictsByFinding.get(finding.finding_id) || finding.verdict_ids).length,
                    aliases: finding.aliases,
                    runId: summary.run_id,
                    verifiedResult: finding.verified_result
                      ? {
                          value: finding.verified_result,
                          source: finding.verified_result_source || "official_evaluator",
                        }
                      : findings.length === 1
                        ? verifiedResult
                        : null,
                  }}
                  onOpenEvidence={(id) => {
                    setActiveTab("evidence");
                    setEvidenceId(id);
                  }}
                />
              )}
            />
          ) : (
            <EmptyBlock title={L("runtimeV3.run.noFindings")} hint={L("runtimeV3.run.noFindingsHint")} />
          )}
        </div>
      ),
    },
    {
      key: "results",
      label: L("g54c.result.tabResults"),
      children: (
        <RunCapabilityResultsPanel
          projectId={view.summary.project_id || ""}
          runId={runId}
        />
      ),
    },
    {
      key: "timeline",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabTimeline"), count: view.timeline.length }),
      children: view.timeline.length ? (
        <PagedItems
          items={[...view.timeline].reverse()}
          pageSize={12}
          className="runtime-v3-timeline runtime-v3-paged-list"
          pagerClassName="product-list-pager"
          resetKey={runId}
          getKey={(event) => String(event.sequence)}
          renderItem={(event) => (
            <article className={`runtime-v3-timeline-card ${event.event_type.includes("failed") ? "failed" : event.event_type.includes("finished") ? "finished" : ""}`}>
              <div className="runtime-v3-timeline-head">
                <Text strong>{event.sequence}. {runtimeV3EventLabel(L, event.event_type)}</Text>
                <Text type="secondary">
                  {L("runtimeV3.run.timelineMeta", {
                    actor: actorLabel(event.actor || "platform", L),
                    time: formatTimestamp(event.occurred_at),
                  })}
                </Text>
              </div>
              {event.summary ? (
                <ReadableExcerpt text={event.summary} limit={280} />
              ) : null}
            </article>
          )}
        />
      ) : <EmptyBlock title={L("runtimeV3.run.noTimeline")} />,
    },
    {
      key: "evidence",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabEvidence"), count: view.evidence.length }),
      children: view.evidence.length ? (
        <PagedItems
          items={view.evidence}
          pageSize={8}
          className="runtime-v3-record-list"
          pagerClassName="product-list-pager"
          resetKey={runId}
          getKey={(item) => item.evidence_id}
          renderItem={(item) => {
            const artifact = view.artifacts.find((candidate) => candidate.artifact_id === item.artifact_id);
            return (
              <article className="runtime-v3-record-card">
                <div className="runtime-v3-record-head">
                  <div>
                    <Text strong>
                      {item.kind
                        ? runtimeV3ObservationKindLabel(L, item.kind)
                        : L("runtimeV3.run.observationsTitle")}
                    </Text>
                  </div>
                  <Text type="secondary">{formatTimestamp(item.observed_at)}</Text>
                </div>
                {item.action_summary ? (
                  <code className="runtime-v3-action-summary">{item.action_summary}</code>
                ) : null}
                {item.summary ? <ReadableExcerpt text={item.summary} limit={320} /> : null}
                <Descriptions
                  size="small"
                  column={1}
                  items={[
                    {
                      key: "target",
                      label: L("runtimeV3.run.target"),
                      children: runtimeV3UserTarget(L, item.target),
                    },
                  ]}
                />
                {item.artifact_id ? (
                  <div className="runtime-v3-record-actions">
                    {artifact ? (
                      <Button
                        size="small"
                        icon={<EyeOutlined />}
                        onClick={() => setPreviewArtifact(artifact)}
                      >
                        {L("v43.reports.artifact.preview")}
                      </Button>
                    ) : null}
                    <Button
                      size="small"
                      icon={<DownloadOutlined />}
                      loading={artifactDownload.isPending}
                      onClick={() => artifactDownload.mutate(item.artifact_id)}
                    >
                      {L("runtimeV3.run.artifactDownload")}
                    </Button>
                    {artifact ? <Text type="secondary">{formatRuntimeV3Bytes(artifact.size)}</Text> : null}
                  </div>
                ) : null}
              </article>
            );
          }}
        />
      ) : <EmptyBlock title={L("runtimeV3.run.noEvidence")} />,
    },
    {
      key: "execution",
      label: L("runtimeV3.run.tabCount", {
        label: L("runtimeV3.run.tabExecution"),
        count: view.actions.length + view.observations.length + view.claims.length + view.verdicts.length,
      }),
      children: (
        <div className="runtime-v3-execution-grid">
          <section>
            <h4>{L("runtimeV3.run.actionsTitle")}</h4>
            {view.actions.length ? (
              <PagedItems
                items={view.actions}
                pageSize={6}
                className="runtime-v3-paged-list"
                pagerClassName="product-list-pager"
                resetKey={runId}
                getKey={(item) => item.action_id}
                renderItem={(item) => (
                  <div className="runtime-v3-mini-card">
                    <SpaceHeader
                      title={runtimeV3ActionKindLabel(L, item.kind)}
                      meta={formatTimestamp(item.occurred_at)}
                      tone={item.status === "accepted" ? "success" : "error"}
                    />
                    {item.summary ? (
                      <ReadableExcerpt text={item.summary} limit={260} />
                    ) : null}
                    <Text type="secondary">{runtimeV3ActionStatusLabel(L, item.status)}</Text>
                  </div>
                )}
              />
            ) : <EmptyBlock title={L("runtimeV3.run.noActions")} />}
          </section>
          <section>
            <h4>{L("runtimeV3.run.observationsTitle")}</h4>
            {view.observations.length ? (
              <PagedItems
                items={view.observations}
                pageSize={6}
                className="runtime-v3-paged-list"
                pagerClassName="product-list-pager"
                resetKey={runId}
                getKey={(item) => item.observation_id}
                renderItem={(item) => (
                  <div className="runtime-v3-mini-card">
                    <SpaceHeader
                      title={runtimeV3ObservationKindLabel(L, item.kind) || L("runtimeV3.run.observationsTitle")}
                      meta={runtimeV3UserTarget(L, item.target) || formatTimestamp(item.occurred_at)}
                      tone={runtimeV3ObservationStatusTone(item.status)}
                    />
                    <ReadableExcerpt
                      text={runtimeV3ObservationSummary(L, item.kind, item.trust_level, item.summary)}
                      limit={280}
                    />
                    <Text type="secondary">{runtimeV3ObservationStatusLabel(L, item.status)} · {runtimeV3ObservationTrustLabel(L, item.trust_level)}</Text>
                  </div>
                )}
              />
            ) : <EmptyBlock title={L("runtimeV3.run.noObservations")} />}
          </section>
          <section>
            <h4>{L("runtimeV3.run.claimsTitle")}</h4>
            {view.claims.length ? (
              <PagedItems
                items={view.claims}
                pageSize={6}
                className="runtime-v3-paged-list"
                pagerClassName="product-list-pager"
                resetKey={runId}
                getKey={(item) => item.claim_id}
                renderItem={(item) => (
                  <div className="runtime-v3-mini-card">
                    <SpaceHeader
                      title={L("runtimeV3.run.claimLabel")}
                      meta={formatTimestamp(item.created_at)}
                    />
                    <MarkdownExcerpt
                      markdown={item.summary}
                      className="runtime-v3-analysis-markdown"
                      collapsible
                    />
                    <Text type="secondary">{item.evidence_ids.length ? `${item.evidence_ids.length} ${L("runtimeV3.run.metricEvidence")}` : L("runtimeV3.run.notAvailable")}</Text>
                  </div>
                )}
              />
            ) : <EmptyBlock title={L("runtimeV3.run.noClaims")} />}
          </section>
          <section>
            <h4>{L("runtimeV3.run.verdictsTitle")}</h4>
            {view.verdicts.length ? (
              <PagedItems
                items={view.verdicts}
                pageSize={6}
                className="runtime-v3-paged-list"
                pagerClassName="product-list-pager"
                resetKey={runId}
                getKey={(item) => item.verdict_id}
                renderItem={(item) => (
                  <div className="runtime-v3-mini-card">
                    <SpaceHeader
                      title={`${runtimeV3VerdictStatusLabel(L, item.status)} · ${L("runtimeV3.run.verdictLabel")}`}
                      meta={formatTimestamp(item.created_at)}
                      tone={item.status === "accepted" ? "success" : item.status === "rejected" ? "error" : "warning"}
                    />
                    <MarkdownExcerpt
                      markdown={item.reason || L("runtimeV3.run.noReason")}
                      className="runtime-v3-analysis-markdown"
                      collapsible
                    />
                  </div>
                )}
              />
            ) : <EmptyBlock title={L("runtimeV3.run.noVerdicts")} />}
          </section>
        </div>
      ),
    },
    {
      key: "approvals",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabApprovals"), count: pendingApprovals.length }),
      children: view.approvals.length ? (
        <PagedItems
          items={view.approvals}
          pageSize={6}
          className="runtime-v3-record-list"
          pagerClassName="product-list-pager"
          resetKey={runId}
          getKey={(item) => item.approval_id}
          renderItem={(item) => (
            <article className="runtime-v3-record-card">
              <div className="runtime-v3-record-head">
                <div>
                  <SpaceTag tone={runtimeV3ApprovalTone(item.status)}>{runtimeV3ApprovalStatusLabel(L, item.status)}</SpaceTag>
                  <Text strong>{L("runtimeV3.run.tabApprovals")}</Text>
                </div>
                {item.status === "pending" ? (
                  <div className="runtime-v3-record-actions">
                    <Button
                      size="small"
                      type="primary"
                      loading={approval.isPending}
                      onClick={() => approval.mutate({ approvalId: item.approval_id, approved: true })}
                    >
                      {L("runtimeV3.run.approve")}
                    </Button>
                    <Button
                      size="small"
                      danger
                      loading={approval.isPending}
                      onClick={() => approval.mutate({ approvalId: item.approval_id, approved: false })}
                    >
                      {L("runtimeV3.run.reject")}
                    </Button>
                  </div>
                ) : null}
              </div>
              <Descriptions
                size="small"
                column={2}
                items={[
                  { key: "target", label: L("runtimeV3.run.approvalTarget"), children: runtimeV3UserTarget(L, item.target) },
                  { key: "risk", label: L("runtimeV3.run.approvalRisk"), children: runtimeV3RiskLabel(L, item.risk) },
                  { key: "expires", label: L("runtimeV3.run.approvalExpires"), children: item.expires_at ? formatTimestamp(item.expires_at) : L("runtimeV3.run.approvalNoExpiry") },
                ]}
              />
            </article>
          )}
        />
      ) : <EmptyBlock title={L("runtimeV3.run.noApprovals")} />,
    },
    {
      key: "evaluator",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabEvaluator"), count: view.evaluator_feedback.length }),
      children: view.evaluator_feedback.length ? (
        <PagedItems
          items={[...view.evaluator_feedback].reverse()}
          pageSize={6}
          className="runtime-v3-record-list"
          pagerClassName="product-list-pager"
          resetKey={runId}
          getKey={(item, index) => `${item.sequence}-${index}`}
          renderItem={(item) => (
            <article className="runtime-v3-record-card">
              <div className="runtime-v3-record-head">
                <SpaceTag tone={runtimeV3EvaluatorTone(item.status)}>{runtimeV3EvaluatorStatusLabel(L, item.status)}</SpaceTag>
                <Text strong>{L("runtimeV3.run.tabEvaluator")}</Text>
                {item.score !== null ? <Text type="secondary">{L("runtimeV3.run.evaluatorScore", { score: item.score })}</Text> : null}
              </div>
              <ReadableExcerpt
                text={item.message || L("runtimeV3.run.evaluatorNoMessage")}
                limit={320}
              />
            </article>
          )}
        />
      ) : <EmptyBlock title={L("runtimeV3.run.noEvaluator")} />,
    },
    {
      key: "artifacts",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabArtifacts"), count: view.artifacts.length }),
      children: view.artifacts.length ? (
        <PagedItems
          items={view.artifacts}
          pageSize={8}
          className="runtime-v3-record-list"
          pagerClassName="product-list-pager"
          resetKey={runId}
          getKey={(item) => item.artifact_id}
          renderItem={(item) => (
            <article className="runtime-v3-record-card">
              <div className="runtime-v3-record-head">
                <div>
                  <Text strong>{runtimeV3MediaTypeLabel(L, item.media_type)}</Text>
                </div>
                <div className="runtime-v3-record-actions">
                  <Button
                    size="small"
                    icon={<EyeOutlined />}
                    onClick={() => setPreviewArtifact(item)}
                  >
                    {L("v43.reports.artifact.preview")}
                  </Button>
                  <Button
                    size="small"
                    icon={<DownloadOutlined />}
                    loading={artifactDownload.isPending && artifactDownload.variables === item.artifact_id}
                    onClick={() => artifactDownload.mutate(item.artifact_id)}
                  >
                    {L("runtimeV3.run.artifactDownload")}
                  </Button>
                </div>
              </div>
              {item.summary ? <ReadableExcerpt text={item.summary} limit={280} /> : null}
              <Text type="secondary">{L("runtimeV3.run.artifactSize", { size: formatRuntimeV3Bytes(item.size) })}</Text>
            </article>
          )}
        />
      ) : <EmptyBlock title={L("runtimeV3.run.noArtifacts")} />,
    },
    {
      key: "report",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabReport"), count: hasReadableReport ? 1 : 0 }),
      children: hasReadableReport ? (
        <div className="runtime-v3-report-view">
          <ProfessionalReportReader
            documents={readableDocuments}
            language={reportLanguage}
            onLanguageChange={setReportLanguage}
          />
        </div>
      ) : reportDetailQuery.isLoading && query.data?.report.status === "final" ? (
        <Skeleton active paragraph={{ rows: 7 }} />
      ) : query.data?.report.status === "pending" || query.data?.report.status === "not_started" ? (
        <EmptyBlock
          title={view.report.status === "pending" ? L("runtimeV3.run.reportPending") : L("runtimeV3.run.noReport")}
          hint={view.report.status !== "pending" ? L("runtimeV3.run.reportNotStarted") : undefined}
        />
      ) : (
        <Alert
          type="info"
          showIcon
          title={L("runtimeV3.run.professionalReportUnavailable")}
          description={L("v43.reports.runs.noReport")}
        />
      ),
    },
  ];
  const tabsByKey = new Map(tabs.map((tab) => [tab.key, tab]));
  const orderedTabs = [
    "findings",
    "report",
    "results",
    "evidence",
    "timeline",
    "execution",
    "approvals",
    "evaluator",
    "artifacts",
  ].flatMap((key) => {
    const tab = tabsByKey.get(key);
    return tab ? [tab] : [];
  });

  return (
    <section className="panel runtime-v3-run-panel">
      <div className="runtime-v3-run-hero">
        <div className="runtime-v3-run-hero-main">
          <p className="eyebrow">{L("runtimeV3.run.eyebrow")}</p>
          <div className="runtime-v3-run-objective" role="heading" aria-level={3}>
            <MarkdownExcerpt
              markdown={summary.objective || L("runtimeV3.run.fallbackTitle")}
              className="runtime-v3-run-objective-markdown"
              collapsible
            />
          </div>
          <div className="runtime-v3-run-identity">
            <Tag color={runtimeV3StatusTone(summary.status)}>
              {runtimeV3StatusLabel(L, summary.status)}
            </Tag>
            <Text type="secondary">{runtimeV3TaskTypeLabel(L, summary.task_type)}</Text>
            {summary.target_lifecycle === "ephemeral" ? (
              <Tag color="processing">{L("runtimeV3.run.ephemeralTarget")}</Tag>
            ) : null}
            {summary.effective_approval_policy === "auto" ? (
              <Tag color="green">{L("runtimeV3.run.approvalAuto")}</Tag>
            ) : summary.effective_approval_policy === "manual" ? (
              <Tag color="gold">{L("runtimeV3.run.approvalManual")}</Tag>
            ) : null}
          </div>
        </div>
        <RuntimeV3RunControls runId={runId} status={summary.status} summary={summary} />
      </div>

      {approval.isError ? <Alert type="error" showIcon title={(approval.error as Error).message} /> : null}
      {artifactDownload.isError ? <Alert type="error" showIcon title={(artifactDownload.error as Error).message} /> : null}

      <div className="runtime-v3-kpi-grid">
        {metricRows.map((row) => (
          <div className="runtime-v3-kpi" key={row.key}>
            <span>{row.label}</span>
            <strong>{row.value}</strong>
          </div>
        ))}
      </div>
      <TaskSolvingPanel runId={runId} summary={summary} />
      <RuntimeV3WorkspaceSyncPanel sync={view.workspace_sync} />

      <Collapse
        ghost
        className="runtime-v3-provenance-collapse"
        items={[
          {
            key: "provenance",
            label: (
              <div className="runtime-v3-section-heading">
                <strong>{L("runtimeV3.run.provenance")}</strong>
                <Text type="secondary">{L("runtimeV3.run.provenanceHint")}</Text>
              </div>
            ),
            children: (
              <ProductRunProvenance summary={summary} />
            ),
          },
        ]}
      />

      <Tabs
        className="runtime-v3-run-tabs"
        activeKey={activeTab}
        onChange={setActiveTab}
        items={orderedTabs}
      />
      <EvidenceDrawer
        open={Boolean(evidenceId)}
        evidenceId={evidenceId}
        detail={reportDetail}
        onClose={() => setEvidenceId("")}
        downloadingArtifactId={
          artifactDownload.isPending
            ? reportDetail?.evidence.find((item) => item.evidence_id === evidenceId)?.artifact_id || ""
            : ""
        }
        onDownloadArtifact={(artifactId) => artifactDownload.mutate(artifactId)}
      />
      <ArtifactPreviewDrawer
        open={Boolean(previewArtifact)}
        runId={runId}
        artifact={previewArtifact}
        onClose={() => setPreviewArtifact(null)}
        onDownload={(artifactId) => artifactDownload.mutate(artifactId)}
        downloading={artifactDownload.isPending && artifactDownload.variables === previewArtifact?.artifact_id}
      />
    </section>
  );
}

function SpaceHeader({
  title,
  meta,
  tone,
}: {
  title: string;
  meta?: string;
  tone?: "success" | "warning" | "error";
}) {
  return (
    <div className="runtime-v3-record-head">
      <Text strong>{title}</Text>
      <div className="runtime-v3-record-actions">
        {tone ? <span className={`runtime-v3-dot ${tone}`} /> : null}
        {meta ? <Text type="secondary">{meta}</Text> : null}
      </div>
    </div>
  );
}

function SpaceTag({ tone, children }: { tone: "success" | "processing" | "warning" | "error" | "default"; children: ReactNode }) {
  const color = tone === "default" ? "default" : tone === "processing" ? "blue" : tone;
  return <Tag color={color}>{children}</Tag>;
}

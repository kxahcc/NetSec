import {
  CheckCircleOutlined,
  ClockCircleOutlined,
  DownloadOutlined,
  FileMarkdownOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  StopOutlined,
} from "@ant-design/icons";
import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Empty,
  Popconfirm,
  Skeleton,
  Tag,
  Tabs,
  Timeline,
  Typography,
} from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, type ReactNode } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { api, streamRuntimeV3Events } from "../api";
import { useI18n } from "../i18n";
import { formatTimestamp } from "../product/time-format";
import type {
  RuntimeV3Finding,
  RuntimeV3RunViewModel,
} from "../types";
import { actorLabel, statusLabel } from "./agent-conversation-labels";
import {
  formatRuntimeV3Bytes,
  formatRuntimeV3Cost,
  runtimeV3ApprovalStatusLabel,
  runtimeV3ApprovalTone,
  runtimeV3CachePercent,
  runtimeV3EnvironmentKindLabel,
  runtimeV3EvaluatorStatusLabel,
  runtimeV3EvaluatorTone,
  runtimeV3EventLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3ObservationSummary,
  runtimeV3ObservationTrustLabel,
  runtimeV3PackLabel,
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
} from "./runtime-v3-format";

const { Paragraph, Text } = Typography;

function downloadRunReportMarkdown(runId: string, markdown: string): void {
  const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `${runId}-report.md`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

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

function capabilityPackSummary(
  L: (key: string, params?: Record<string, string | number | boolean>) => string,
  packs: string[],
): string {
  if (!packs.length) return L("runtimeV3.run.notAvailable");
  const labels = packs.map((packId) => runtimeV3PackLabel(L, packId));
  return labels.length > 8 ? `${labels.slice(0, 8).join("、")} +${labels.length - 8}` : labels.join("、");
}

export function RuntimeV3RunPanel({ runId }: { runId: string }) {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ["runtime-v3-run-view", runId],
    queryFn: () => api.runtimeV3Run(runId) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: (currentQuery) =>
      ["planned", "running", "paused"].includes(String(currentQuery.state.data?.summary.status || ""))
        ? 2500
        : false,
    refetchIntervalInBackground: true,
  });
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
  const control = useMutation({
    mutationFn: async (operation: "pause" | "resume" | "cancel") => {
      if (operation === "pause") return api.pauseRuntimeV3Run(runId);
      if (operation === "resume") return api.resumeRuntimeV3Run(runId);
      return api.cancelRuntimeV3Run(runId);
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view", runId] });
    },
  });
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
          message={L("runtimeV3.run.unavailable")}
          description={L("runtimeV3.run.unavailableHint")}
        />
      </section>
    );
  }

  const view = query.data;
  const summary = view.summary;
  const isPaused = summary.status === "paused";
  const isActive = ["planned", "running"].includes(summary.status);
  const pendingApprovals = view.approvals.filter((item) => item.status === "pending");
  const promptTokens = Number(summary.prompt_tokens || 0);
  const cachedTokens = Number(summary.cached_prompt_tokens || 0);
  const cacheRate = runtimeV3CachePercent(promptTokens, cachedTokens, summary.cache_hit_rate);
  const cacheSamples = view.harness_metrics?.cache?.measured_samples;
  const hasCacheSample = cacheSamples === undefined ? promptTokens > 0 : cacheSamples > 0;
  const findings = view.findings;
  const verdictsByFinding = new Map<string, string[]>();
  view.verdicts.forEach((verdict) => {
    if (!verdict.canonical_finding_id) return;
    const rows = verdictsByFinding.get(verdict.canonical_finding_id) || [];
    rows.push(`${verdict.status}:${verdict.verdict_id}`);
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

  const renderFinding = (finding: RuntimeV3Finding) => (
    <article className="runtime-v3-finding-card" key={finding.finding_id}>
      <div className="runtime-v3-record-head">
        <div>
          <Text strong>{finding.title || L("runtimeV3.run.findingFallback")}</Text>
          <Text type="secondary" className="runtime-v3-record-id">{finding.finding_id}</Text>
        </div>
        <Tag color="green">{L("runtimeV3.run.metricFindings")}</Tag>
      </div>
      {finding.summary ? <Paragraph>{finding.summary}</Paragraph> : null}
      <div className="runtime-v3-tag-row">
        <Text type="secondary">{L("runtimeV3.run.evidenceRefs")}</Text>
        {finding.evidence_ids.length ? finding.evidence_ids.map((id) => <Tag key={id}>{id}</Tag>) : <Tag>{L("runtimeV3.run.notAvailable")}</Tag>}
      </div>
      <div className="runtime-v3-tag-row">
        <Text type="secondary">{L("runtimeV3.run.verdictRefs")}</Text>
        {(verdictsByFinding.get(finding.finding_id) || finding.verdict_ids).length
          ? (verdictsByFinding.get(finding.finding_id) || finding.verdict_ids).map((id) => <Tag key={id}>{id}</Tag>)
          : <Tag>{L("runtimeV3.run.notAvailable")}</Tag>}
      </div>
      {finding.aliases.length ? (
        <div className="runtime-v3-tag-row">
          <Text type="secondary">{L("runtimeV3.run.aliases")}</Text>
          {finding.aliases.map((alias) => <Tag key={alias}>{alias}</Tag>)}
        </div>
      ) : null}
    </article>
  );

  const tabs = [
    {
      key: "findings",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabFindings"), count: findings.length }),
      children: findings.length ? (
        <div className="runtime-v3-record-list">
          {view.findings.map(renderFinding)}
        </div>
      ) : (
        <EmptyBlock title={L("runtimeV3.run.noFindings")} hint={L("runtimeV3.run.noFindingsHint")} />
      ),
    },
    {
      key: "timeline",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabTimeline"), count: view.timeline.length }),
      children: view.timeline.length ? (
        <Timeline
          className="runtime-v3-timeline"
          items={[...view.timeline].reverse().map((event) => ({
            key: event.sequence,
            color: event.event_type.includes("failed") ? "red" : event.event_type.includes("finished") ? "green" : "blue",
            children: (
              <div className="runtime-v3-timeline-row">
                <div className="runtime-v3-timeline-head">
                  <Text strong>{event.sequence}. {runtimeV3EventLabel(L, event.event_type)}</Text>
                  <Text type="secondary">
                    {L("runtimeV3.run.timelineMeta", {
                      actor: actorLabel(event.actor || "platform", L),
                      time: formatTimestamp(event.occurred_at),
                    })}
                  </Text>
                </div>
                {event.summary ? <Paragraph>{event.summary}</Paragraph> : null}
              </div>
            ),
          }))}
        />
      ) : <EmptyBlock title={L("runtimeV3.run.noTimeline")} />,
    },
    {
      key: "evidence",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabEvidence"), count: view.evidence.length }),
      children: view.evidence.length ? (
        <div className="runtime-v3-record-list">
          {view.evidence.map((item) => {
            const artifact = view.artifacts.find((candidate) => candidate.artifact_id === item.artifact_id);
            return (
              <article className="runtime-v3-record-card" key={item.evidence_id}>
                <div className="runtime-v3-record-head">
                  <div>
                    <Text strong>{item.kind || item.evidence_id}</Text>
                    <Text type="secondary" className="runtime-v3-record-id">{item.evidence_id}</Text>
                  </div>
                  <Text type="secondary">{formatTimestamp(item.observed_at)}</Text>
                </div>
                {item.summary ? <Paragraph>{item.summary}</Paragraph> : null}
                <Descriptions
                  size="small"
                  column={2}
                  items={[
                    { key: "target", label: L("runtimeV3.run.target"), children: item.target || L("runtimeV3.run.notAvailable") },
                    { key: "observation", label: L("runtimeV3.run.observation", { id: item.observation_id || "—" }), children: item.observation_id || "—" },
                  ]}
                />
                {item.artifact_id ? (
                  <div className="runtime-v3-record-actions">
                    <Text code>{item.artifact_id}</Text>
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
          })}
        </div>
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
            {view.actions.length ? view.actions.map((item) => (
              <div className="runtime-v3-mini-card" key={item.action_id}>
                <SpaceHeader
                  title={item.summary || L("runtimeV3.run.actionFallback", { id: item.action_id })}
                  meta={formatTimestamp(item.occurred_at)}
                  tone={item.status === "accepted" ? "success" : "error"}
                />
                <Text type="secondary">{item.kind} · {item.action_id}</Text>
              </div>
            )) : <EmptyBlock title={L("runtimeV3.run.noActions")} />}
          </section>
          <section>
            <h4>{L("runtimeV3.run.observationsTitle")}</h4>
            {view.observations.length ? view.observations.map((item) => (
              <div className="runtime-v3-mini-card" key={item.observation_id}>
                <SpaceHeader
                  title={
                    runtimeV3ObservationSummary(L, item.kind, item.trust_level, item.summary)
                    || runtimeV3ObservationKindLabel(L, item.kind)
                    || L("runtimeV3.run.observationLabel", { id: item.observation_id })
                  }
                  meta={item.target || formatTimestamp(item.occurred_at)}
                  tone={item.status === "ok" ? "success" : "warning"}
                />
                <Text type="secondary">
                  {runtimeV3ObservationKindLabel(L, item.kind)} · {runtimeV3ObservationTrustLabel(L, item.trust_level)}
                </Text>
              </div>
            )) : <EmptyBlock title={L("runtimeV3.run.noObservations")} />}
          </section>
          <section>
            <h4>{L("runtimeV3.run.claimsTitle")}</h4>
            {view.claims.length ? view.claims.map((item) => (
              <div className="runtime-v3-mini-card" key={item.claim_id}>
                <SpaceHeader
                  title={item.summary || L("runtimeV3.run.claimFallback", { id: item.claim_id })}
                  meta={formatTimestamp(item.created_at)}
                />
                <Text type="secondary">{item.evidence_ids.join(", ") || L("runtimeV3.run.notAvailable")}</Text>
              </div>
            )) : <EmptyBlock title={L("runtimeV3.run.noClaims")} />}
          </section>
          <section>
            <h4>{L("runtimeV3.run.verdictsTitle")}</h4>
            {view.verdicts.length ? view.verdicts.map((item) => (
              <div className="runtime-v3-mini-card" key={item.verdict_id}>
                <SpaceHeader
                  title={L("runtimeV3.run.verdictLabel") + ` ${item.verdict_id}`}
                  meta={formatTimestamp(item.created_at)}
                  tone={item.status === "accepted" ? "success" : item.status === "rejected" ? "error" : "warning"}
                />
                <Text>{item.reason || L("runtimeV3.run.noReason")}</Text>
                <Text type="secondary" className="runtime-v3-record-id">{L("runtimeV3.run.claimLabel")} {item.claim_id}</Text>
              </div>
            )) : <EmptyBlock title={L("runtimeV3.run.noVerdicts")} />}
          </section>
        </div>
      ),
    },
    {
      key: "approvals",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabApprovals"), count: pendingApprovals.length }),
      children: view.approvals.length ? (
        <div className="runtime-v3-record-list">
          {view.approvals.map((item) => (
            <article className="runtime-v3-record-card" key={item.approval_id}>
              <div className="runtime-v3-record-head">
                <div>
                  <SpaceTag tone={runtimeV3ApprovalTone(item.status)}>{runtimeV3ApprovalStatusLabel(L, item.status)}</SpaceTag>
                  <Text strong className="runtime-v3-record-id">{item.approval_id}</Text>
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
                  { key: "target", label: L("runtimeV3.run.approvalTarget"), children: item.target || "—" },
                  { key: "risk", label: L("runtimeV3.run.approvalRisk"), children: item.risk || "—" },
                  { key: "action", label: L("runtimeV3.run.approvalAction"), children: item.action_sha256 || item.action_id || "—" },
                  { key: "scope", label: L("runtimeV3.run.approvalScope"), children: item.scope_hash || "—" },
                  { key: "expires", label: L("runtimeV3.run.approvalExpires"), children: item.expires_at ? formatTimestamp(item.expires_at) : L("runtimeV3.run.approvalNoExpiry") },
                ]}
              />
            </article>
          ))}
        </div>
      ) : <EmptyBlock title={L("runtimeV3.run.noApprovals")} />,
    },
    {
      key: "evaluator",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabEvaluator"), count: view.evaluator_feedback.length }),
      children: view.evaluator_feedback.length ? (
        <div className="runtime-v3-record-list">
          {[...view.evaluator_feedback].reverse().map((item, index) => (
            <article className="runtime-v3-record-card" key={`${item.sequence}-${index}`}>
              <div className="runtime-v3-record-head">
                <SpaceTag tone={runtimeV3EvaluatorTone(item.status)}>{runtimeV3EvaluatorStatusLabel(L, item.status)}</SpaceTag>
                <Text strong>{item.submission_id || L("runtimeV3.run.evaluatorEvent", { sequence: item.sequence })}</Text>
                {item.score !== null ? <Text type="secondary">{L("runtimeV3.run.evaluatorScore", { score: item.score })}</Text> : null}
              </div>
              <Paragraph>{item.message || L("runtimeV3.run.evaluatorNoMessage")}</Paragraph>
            </article>
          ))}
        </div>
      ) : <EmptyBlock title={L("runtimeV3.run.noEvaluator")} />,
    },
    {
      key: "artifacts",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabArtifacts"), count: view.artifacts.length }),
      children: view.artifacts.length ? (
        <div className="runtime-v3-record-list">
          {view.artifacts.map((item) => (
            <article className="runtime-v3-record-card" key={item.artifact_id}>
              <div className="runtime-v3-record-head">
                <div>
                  <Text strong>{item.artifact_id}</Text>
                  <Text type="secondary" className="runtime-v3-record-id">{item.media_type || "application/octet-stream"}</Text>
                </div>
                <Button
                  size="small"
                  icon={<DownloadOutlined />}
                  loading={artifactDownload.isPending}
                  onClick={() => artifactDownload.mutate(item.artifact_id)}
                >
                  {L("runtimeV3.run.artifactDownload")}
                </Button>
              </div>
              {item.summary ? <Paragraph>{item.summary}</Paragraph> : null}
              <Text type="secondary">{L("runtimeV3.run.artifactSize", { size: formatRuntimeV3Bytes(item.size) })}</Text>
              <Text code className="runtime-v3-hash">{L("runtimeV3.run.artifactSha", { sha: item.sha256 })}</Text>
            </article>
          ))}
        </div>
      ) : <EmptyBlock title={L("runtimeV3.run.noArtifacts")} />,
    },
    {
      key: "report",
      label: L("runtimeV3.run.tabCount", { label: L("runtimeV3.run.tabReport"), count: view.report.markdown ? 1 : 0 }),
      children: view.report.markdown ? (
        <div className="runtime-v3-report-view">
          <div className="runtime-v3-report-toolbar">
            <div>
              <Text strong>{L("runtimeV3.run.reportMarkdown")}</Text>
              <Tag color={runtimeV3ReportStatusTone(view.report.status)}>
                {runtimeV3ReportStatusLabel(L, view.report.status)}
              </Tag>
            </div>
            {view.report.status === "final" ? (
              <Button
                icon={<FileMarkdownOutlined />}
                onClick={() => downloadRunReportMarkdown(runId, view.report.markdown)}
              >
                {L("runtimeV3.run.downloadReport")}
              </Button>
            ) : null}
          </div>
          <Descriptions
            size="small"
            bordered
            column={{ xs: 1, sm: 2, lg: 3 }}
            items={[
              {
                key: "reportId",
                label: L("r4.reports.reportId"),
                children: view.report.report_id || L("runtimeV3.run.notAvailable"),
              },
              {
                key: "generatedAt",
                label: L("r4.reports.generatedAt"),
                children: view.report.generated_at
                  ? formatTimestamp(view.report.generated_at)
                  : L("runtimeV3.run.notAvailable"),
              },
              {
                key: "sourceRevision",
                label: L("r4.reports.sourceRevision"),
                children: String(view.report.source_revision ?? 0),
              },
              {
                key: "sourceHash",
                label: L("r4.reports.reportSourceHash"),
                children: (
                  <Text code className="runtime-v3-hash">
                    {view.report.source_sha256 || L("runtimeV3.run.notAvailable")}
                  </Text>
                ),
              },
              {
                key: "contentHash",
                label: L("r4.reports.reportContentHash"),
                children: (
                  <Text code className="runtime-v3-hash">
                    {view.report.content_sha256 || L("runtimeV3.run.notAvailable")}
                  </Text>
                ),
              },
            ]}
          />
          <div className="runtime-v3-markdown">
            <ReactMarkdown remarkPlugins={[remarkGfm]}>{view.report.markdown}</ReactMarkdown>
          </div>
        </div>
      ) : (
        <EmptyBlock
          title={view.report.status === "pending" ? L("runtimeV3.run.reportPending") : L("runtimeV3.run.noReport")}
          hint={view.report.status !== "pending" ? L("runtimeV3.run.reportNotStarted") : undefined}
        />
      ),
    },
  ];

  return (
    <section className="panel runtime-v3-run-panel">
      <div className="runtime-v3-run-hero">
        <div className="runtime-v3-run-hero-main">
          <p className="eyebrow">{L("runtimeV3.run.eyebrow")}</p>
          <h3 className="runtime-v3-run-objective" title={summary.objective || undefined}>
            {summary.objective || L("runtimeV3.run.fallbackTitle")}
          </h3>
          <div className="runtime-v3-run-identity">
            <Text code>{summary.run_id}</Text>
            <Tag color={runtimeV3StatusTone(summary.status)}>
              {runtimeV3StatusLabel(L, summary.status)}
            </Tag>
            <Text type="secondary">{runtimeV3TaskTypeLabel(L, summary.task_type)}</Text>
          </div>
        </div>
        <div className="runtime-v3-run-actions">
          {isActive ? (
            <Button
              icon={<PauseCircleOutlined />}
              loading={control.isPending}
              onClick={() => control.mutate("pause")}
            >
              {L("runtimeV3.run.pause")}
            </Button>
          ) : null}
          {isPaused ? (
            <Button
              type="primary"
              icon={<PlayCircleOutlined />}
              loading={control.isPending}
              onClick={() => control.mutate("resume")}
            >
              {L("runtimeV3.run.resume")}
            </Button>
          ) : null}
          {isActive || isPaused ? (
            <Popconfirm
              title={L("runtimeV3.run.cancelConfirm")}
              okText={L("runtimeV3.run.cancelOk")}
              cancelText={L("runtimeV3.run.cancelDismiss")}
              onConfirm={() => control.mutate("cancel")}
            >
              <Button
                danger
                icon={<StopOutlined />}
                loading={control.isPending}
              >
                {L("runtimeV3.run.cancel")}
              </Button>
            </Popconfirm>
          ) : null}
        </div>
      </div>

      {control.isError ? <Alert type="error" showIcon message={(control.error as Error).message} /> : null}
      {approval.isError ? <Alert type="error" showIcon message={(approval.error as Error).message} /> : null}
      {artifactDownload.isError ? <Alert type="error" showIcon message={(artifactDownload.error as Error).message} /> : null}

      <div className="runtime-v3-kpi-grid">
        {metricRows.map((row) => (
          <div className="runtime-v3-kpi" key={row.key}>
            <span>{row.label}</span>
            <strong>{row.value}</strong>
          </div>
        ))}
      </div>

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
              <Descriptions
                size="small"
                bordered
                column={{ xs: 1, sm: 2, lg: 3 }}
                items={[
            { key: "run", label: L("runtimeV3.run.runId"), children: summary.run_id },
            { key: "task", label: L("runtimeV3.run.taskId"), children: summary.task_id || "—" },
            { key: "role", label: L("runtimeV3.run.role"), children: summary.agent_role || L("runtimeV3.run.notAvailable") },
            { key: "profile", label: L("runtimeV3.run.profile"), children: summary.agent_profile_id || L("runtimeV3.run.notAvailable") },
            { key: "environment", label: L("runtimeV3.run.metricEnvironment"), children: summary.environment_id || L("runtimeV3.run.notAvailable") },
            { key: "environmentKind", label: L("runtimeV3.run.environmentKind"), children: runtimeV3EnvironmentKindLabel(L, summary.environment_kind || "") },
            { key: "packs", label: L("runtimeV3.run.packs"), children: capabilityPackSummary(L, summary.capability_packs || []) },
            { key: "scope", label: L("runtimeV3.run.scopeTargets"), children: (summary.scope_targets || []).join(", ") || L("runtimeV3.run.notAvailable") },
            { key: "resourceScope", label: L("runtimeV3.run.resourceScope"), children: (summary.resource_scope_targets || []).join(", ") || L("runtimeV3.run.notAvailable") },
            { key: "adapter", label: L("runtimeV3.run.adapter"), children: summary.adapter_id || L("runtimeV3.run.notAvailable") },
            { key: "package", label: L("runtimeV3.run.taskPackage"), children: summary.task_package || L("runtimeV3.run.notAvailable") },
            { key: "projectMaterials", label: L("runtimeV3.run.projectMaterials"), children: (summary.project_materials || []).length ? (summary.project_materials || []).map((item) => `${item.name} → ${item.workspace_path}`).join(" · ") : L("runtimeV3.run.notAvailable") },
            { key: "provider", label: L("runtimeV3.run.provider"), children: summary.provider_identity || L("runtimeV3.run.notAvailable") },
            { key: "model", label: L("runtimeV3.run.model"), children: summary.model_identity || L("runtimeV3.run.notAvailable") },
            { key: "revision", label: L("runtimeV3.run.metricRevision"), children: summary.revision },
            { key: "terminal", label: L("runtimeV3.run.terminalReason"), children: summary.terminal_reason ? statusLabel(summary.terminal_reason, L) : L("runtimeV3.run.notAvailable") },
            { key: "contractFailures", label: L("runtimeV3.run.metricContractFailures"), children: summary.contract_failure_count || 0 },
            { key: "duplicateActions", label: L("runtimeV3.run.metricDuplicateActions"), children: summary.duplicate_action_count || 0 },
                ]}
              />
            ),
          },
        ]}
      />

      <Tabs className="runtime-v3-run-tabs" items={tabs} />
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

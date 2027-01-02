import { FileTextOutlined, ReloadOutlined, ThunderboltOutlined } from "@ant-design/icons";
import {
  Alert,
  Button,
  Empty,
  Progress,
  Segmented,
  Select,
  Skeleton,
  Space,
  Table,
  Tag,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../../api";
import {
  ProjectAnalyticsInsights,
  RunHarnessMetricsCard,
  type AnalyticsCacheMode,
} from "../../components/runtime-v3-analytics-insights";
import { RuntimeV3TraceExplorer } from "../../components/runtime-v3-trace-explorer";
import { WorkspaceOverview } from "../../components/product-workspace";
import { ProjectQuickSelect } from "../../components/project-quick-select";
import {
  formatRuntimeV3Cost,
  runtimeV3MediaTypeLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { rememberSelectedRun } from "../../product/handoff";
import { userFacingErrorMessage } from "../../product/error-message";
import type { WorkspaceId } from "../../product/workspaces";
import { formatCount } from "../../product/number-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { usePaging } from "../../product/table-paging";
import { formatTimestamp } from "../../product/time-format";
import { useProductProjects } from "../../product/use-product-projects";
import type {
  RuntimeV3Artifact,
  RuntimeV3Evidence,
  RuntimeV3Finding,
  RuntimeV3Observation,
  ProjectRunAnalyticsView,
  RuntimeV3RunSummary,
  RuntimeV3RunViewModel,
} from "../../types";

const { Paragraph, Text } = Typography;

type RuntimeV3AnalyticsPageProps = {
  currentProjectId?: string;
  onSelectProject?: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
};

type StatusFilter = "all" | "active" | "finished" | "attention";

type BreakdownRow = {
  key: string;
  label: string;
  count: number;
  percent: number;
};

function hasRunModelTelemetry(run: RuntimeV3RunSummary): boolean {
  return Boolean(
    Number(run.prompt_tokens || 0) > 0
    || Number(run.completion_tokens || 0) > 0,
  );
}

function countBy<T>(rows: T[], keyOf: (row: T) => string): Array<[string, number]> {
  const counts = new Map<string, number>();
  for (const row of rows) {
    const key = keyOf(row).trim();
    if (!key) continue;
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts.entries()].sort((left, right) => right[1] - left[1]);
}

function breakdownRows(
  rows: Array<[string, number]>,
  label: (key: string) => string,
): BreakdownRow[] {
  const total = rows.reduce((sum, [, count]) => sum + count, 0);
  return rows.slice(0, 6).map(([key, count]) => ({
    key,
    label: label(key),
    count,
    percent: total ? Math.max(1, Math.round((count / total) * 100)) : 0,
  }));
}

export function RuntimeV3AnalyticsPage({
  currentProjectId = "",
  onSelectProject,
  onOpenWorkspace,
}: RuntimeV3AnalyticsPageProps) {
  const { L, locale } = useI18n();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const projectId = currentProjectId;
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [taskTypeFilter, setTaskTypeFilter] = useState("all");
  const [selectedRunId, setSelectedRunId] = useState("");
  const [cacheMode, setCacheMode] = useState<AnalyticsCacheMode>("cumulative");
  const paging = usePaging(
    8,
    (total) => L("analytics.pagingTotal", { total }),
    { showSizeChanger: false },
  );

  const runsQuery = useQuery({
    queryKey: ["runtime-v3-runs", projectId || "all"],
    queryFn: () => api.runtimeV3Runs(100, projectId) as Promise<RuntimeV3RunSummary[]>,
    enabled: Boolean(projectId),
    refetchInterval: 4000,
  });
  const analyticsQuery = useQuery({
    queryKey: productQueryKeys.analytics(projectId || "none"),
    queryFn: () => productApi.getProjectAnalytics(projectId) as Promise<ProjectRunAnalyticsView>,
    enabled: Boolean(projectId),
    refetchInterval: 5000,
  });
  const analytics = analyticsQuery.data || null;
  const analyticsRunById = useMemo(
    () => new Map((analytics?.runs || []).map((row) => [row.run_id, row])),
    [analytics?.runs],
  );
  const runs = useMemo(() => runsQuery.data || [], [runsQuery.data]);
  const taskTypes = useMemo(
    () => [...new Set(runs.map((run) => run.task_type).filter(Boolean))].sort(),
    [runs],
  );
  const filteredRuns = useMemo(
    () => runs.filter((run) => {
      if (taskTypeFilter !== "all" && run.task_type !== taskTypeFilter) return false;
      if (statusFilter === "active") return ["planned", "running", "paused"].includes(run.status);
      if (statusFilter === "finished") return run.status === "succeeded";
      if (statusFilter === "attention") return ["partial", "failed", "cancelled"].includes(run.status);
      return true;
    }),
    [runs, statusFilter, taskTypeFilter],
  );

  useEffect(() => {
    paging.clampTo(filteredRuns.length);
  }, [filteredRuns.length, paging.clampTo]);

  useEffect(() => {
    if (!filteredRuns.length) {
      setSelectedRunId("");
      return;
    }
    if (!selectedRunId || !filteredRuns.some((run) => run.run_id === selectedRunId)) {
      setSelectedRunId(filteredRuns[0].run_id);
    }
  }, [filteredRuns, selectedRunId]);

  const selectedSummary = filteredRuns.find((run) => run.run_id === selectedRunId) || null;
  const viewQuery = useQuery({
    queryKey: ["runtime-v3-run-view", selectedRunId, locale],
    queryFn: () => api.runtimeV3Run(selectedRunId, locale) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(selectedRunId),
    retry: false,
    refetchInterval: selectedSummary && ["planned", "running", "paused"].includes(selectedSummary.status)
      ? 2500
      : false,
    refetchIntervalInBackground: true,
  });
  const view = viewQuery.data || null;

  const totalTurns = runs.reduce((sum, run) => sum + Number(run.turn_count || 0), 0);
  const totalObservations = runs.reduce((sum, run) => sum + Number(run.observation_count || 0), 0);
  const totalEvidence = runs.reduce((sum, run) => sum + Number(run.evidence_count || 0), 0);
  const contractFailures = runs.reduce((sum, run) => sum + Number(run.contract_failure_count || 0), 0);
  const duplicateActions = runs.reduce((sum, run) => sum + Number(run.duplicate_action_count || 0), 0);
  const activeRuns = runs.filter((run) => ["planned", "running", "paused"].includes(run.status)).length;
  const finalReports = runs.filter((run) => run.report_status === "final").length;
  const notCollected = L("r3.agent.contextNotCollected");
  const projectRunTotal = analytics?.scope.run_count ?? runs.length;
  const runsListTruncated = projectRunTotal > runs.length;
  const modelUsage = analytics?.model_usage || null;
  const harnessAggregate = analytics?.harness || null;
  const hasModelTelemetry = modelUsage
    ? modelUsage.measured_runs > 0
    : runs.some(hasRunModelTelemetry);
  const totalTokens = modelUsage
    ? modelUsage.prompt_tokens + modelUsage.completion_tokens
    : runs.reduce((sum, run) => sum + Number(run.prompt_tokens || 0) + Number(run.completion_tokens || 0), 0);
  const totalModelCalls = modelUsage
    ? modelUsage.model_calls
    : runs.reduce((sum, run) => sum + Number(run.model_calls || 0), 0);
  const totalCost = modelUsage
    ? modelUsage.estimated_cost_usd
    : runs.reduce((sum, run) => sum + Number(run.estimated_cost_usd || 0), 0);
  const selectedProjectCache = harnessAggregate
    ? cacheMode === "steady"
      ? harnessAggregate.steady_state_cache_hit_rate
      : harnessAggregate.overall_cache_hit_rate
    : null;
  const projectCacheLabel = selectedProjectCache === null
    ? notCollected
    : `${Math.round(selectedProjectCache * 1000) / 10}%`;

  const evidenceMix = useMemo<BreakdownRow[]>(
    () => breakdownRows(
      countBy<RuntimeV3Evidence>(view?.evidence || [], (item) => item.kind),
      (kind) => runtimeV3ObservationKindLabel(L, kind),
    ),
    [L, view?.evidence],
  );
  const observationMix = useMemo<BreakdownRow[]>(
    () => breakdownRows(
      countBy<RuntimeV3Observation>(view?.observations || [], (item) => item.kind),
      (kind) => runtimeV3ObservationKindLabel(L, kind),
    ),
    [L, view?.observations],
  );
  const artifactTypes = useMemo<BreakdownRow[]>(
    () => breakdownRows(
      countBy<RuntimeV3Artifact>(view?.artifacts || [], (item) => item.media_type || "application/octet-stream"),
      (mediaType) => runtimeV3MediaTypeLabel(L, mediaType),
    ),
    [L, view?.artifacts],
  );

  const columns: ColumnsType<RuntimeV3RunSummary> = [
    {
      title: L("analytics.column.run"),
      key: "run",
      width: 180,
      render: (_, run) => (
        <div className="runtime-v3-analytics-run-cell">
          <Text strong title={run.objective}>{run.objective || L("runtimeV3.run.fallbackTitle")}</Text>
        </div>
      ),
    },
    {
      title: L("analytics.column.status"),
      key: "status",
      width: 72,
      render: (_, run) => <Tag color={runtimeV3StatusTone(run.status)}>{runtimeV3StatusLabel(L, run.status)}</Tag>,
    },
    {
      title: L("analytics.column.type"),
      key: "type",
      width: 90,
      render: (_, run) => {
        const label = runtimeV3TaskTypeLabel(L, run.task_type);
        return (
          <span className="runtime-v3-analytics-type-cell" title={label}>
            {label}
          </span>
        );
      },
    },
    {
      title: L("analytics.column.turns"),
      key: "turns",
      width: 48,
      render: (_, run) => formatCount(run.turn_count),
    },
    {
      title: L("analytics.column.evidence"),
      key: "evidence",
      width: 52,
      render: (_, run) => formatCount(run.evidence_count),
    },
    {
      title: L("analytics.column.report"),
      key: "report",
      width: 68,
      render: (_, run) => (
        <Tag color={runtimeV3ReportStatusTone(run.report_status)}>
          {runtimeV3ReportStatusLabel(L, run.report_status)}
        </Tag>
      ),
    },
    {
      title: L("analytics.column.cache"),
      key: "cache",
      width: 70,
      render: (_, run) => {
        const measured = analyticsRunById.get(run.run_id);
        if (!measured || measured.cache_measured_samples <= 0 || measured.cache_hit_rate === null) {
          return notCollected;
        }
        return `${Math.round(measured.cache_hit_rate * 1000) / 10}%`;
      },
    },
    {
      title: L("analytics.column.cost"),
      key: "cost",
      width: 68,
      align: "right",
      render: (_, run) => {
        const measured = analyticsRunById.get(run.run_id);
        const hasTelemetry = measured
          ? measured.has_model_telemetry
          : Number(run.prompt_tokens || 0) > 0 || Number(run.completion_tokens || 0) > 0;
        return hasTelemetry
          ? formatRuntimeV3Cost(Number(measured?.estimated_cost_usd ?? run.estimated_cost_usd ?? 0))
          : notCollected;
      },
    },
  ];

  const refresh = () => {
    void runsQuery.refetch();
    void analyticsQuery.refetch();
    if (selectedRunId) void viewQuery.refetch();
  };

  return (
    <div className="span-12 runtime-v3-page-stack runtime-v3-analytics-page">
      <WorkspaceOverview
        eyebrow={L("analytics.eyebrow")}
        title={L("analytics.title")}
        description={L("analytics.description")}
        metrics={[
          { label: L("analytics.metricRuns"), value: formatCount(runs.length) },
          { label: L("analytics.metricActive"), value: formatCount(activeRuns) },
          { label: L("analytics.metricEvidence"), value: formatCount(totalEvidence) },
          { label: L("analytics.metricReports"), value: formatCount(finalReports) },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={runsQuery.isFetching || analyticsQuery.isFetching} onClick={refresh}>
              {L("common.refresh")}
            </Button>
            <Button onClick={() => onOpenWorkspace?.("project_tasks")}>{L("analytics.openTaskCenter")}</Button>
            <Button icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>
              {L("analytics.openReports")}
            </Button>
          </Space>
        )}
      >
        {projects.length > 1 ? (
          <div className="runtime-v3-project-picker">
            <Text type="secondary">{L("analytics.project")}</Text>
            <ProjectQuickSelect
              value={projectId || undefined}
              placeholder={L("analytics.projectPlaceholder")}
              projects={projects}
              onChange={(value) => onSelectProject?.(value)}
            />
          </div>
        ) : null}
      </WorkspaceOverview>

      <section className="panel span-12 runtime-v3-analytics-efficiency">
        <div className="runtime-v3-section-head-row">
          <div>
            <p className="eyebrow">{L("analytics.efficiencyEyebrow")}</p>
            <h2>{L("analytics.efficiencyTitle")}</h2>
          </div>
          <Text type="secondary">
            {hasModelTelemetry ? L("analytics.efficiencyHint") : L("analytics.telemetryUnavailable")}
          </Text>
        </div>
        <div className="runtime-v3-analytics-kpis">
          <AnalyticsKpi label={L("analytics.metricTurns")} value={hasModelTelemetry ? formatCount(totalTurns) : notCollected} />
          <AnalyticsKpi label={L("analytics.metricModelCalls")} value={hasModelTelemetry ? formatCount(totalModelCalls) : notCollected} />
          <AnalyticsKpi label={L("analytics.metricTokens")} value={hasModelTelemetry ? formatCount(totalTokens) : notCollected} />
          <AnalyticsKpi
            label={L(cacheMode === "steady" ? "analytics.metricCacheSteady" : "analytics.metricCacheCumulative")}
            value={projectCacheLabel}
          />
          <AnalyticsKpi label={L("analytics.metricCost")} value={hasModelTelemetry ? formatRuntimeV3Cost(totalCost) : notCollected} />
          <AnalyticsKpi label={L("analytics.metricObservations")} value={formatCount(totalObservations)} />
          <AnalyticsKpi
            label={L("analytics.metricContractFailures")}
            value={formatCount(contractFailures)}
            tone={contractFailures ? "danger" : "ok"}
          />
          <AnalyticsKpi
            label={L("analytics.metricDuplicates")}
            value={formatCount(duplicateActions)}
            tone={duplicateActions ? "warn" : "ok"}
          />
        </div>
      </section>

      {analyticsQuery.isError ? (
        <Alert
          className="span-12"
          type="warning"
          showIcon
          title={L("analytics.loadFailed")}
          description={userFacingErrorMessage(analyticsQuery.error, L)}
          action={<Button size="small" onClick={() => void analyticsQuery.refetch()}>{L("r3.common.retry")}</Button>}
        />
      ) : (
        <ProjectAnalyticsInsights
          analytics={analytics}
          cacheMode={cacheMode}
          onCacheModeChange={setCacheMode}
          onSelectRun={(runId) => {
            setStatusFilter("all");
            setTaskTypeFilter("all");
            setSelectedRunId(runId);
          }}
        />
      )}

      <div className="runtime-v3-analytics-layout">
        <section className="panel runtime-v3-analytics-runs">
          <div className="runtime-v3-section-head-row">
            <div>
              <p className="eyebrow">{L("analytics.runsEyebrow")}</p>
              <h2>{L("analytics.runsTitle")}</h2>
            </div>
            <Text type="secondary">
              {runsListTruncated
                ? L("analytics.runsTruncated", {
                  shown: formatCount(runs.length),
                  total: formatCount(projectRunTotal),
                })
                : L("analytics.runsHint")}
            </Text>
          </div>
          <div className="runtime-v3-analytics-filters">
            <Segmented
              value={statusFilter}
              onChange={(value) => {
                setStatusFilter(String(value) as StatusFilter);
                paging.reset();
              }}
              options={[
                { value: "all", label: L("analytics.statusAll") },
                { value: "active", label: L("analytics.statusActive") },
                { value: "finished", label: L("analytics.statusFinished") },
                { value: "attention", label: L("analytics.statusAttention") },
              ]}
            />
            <Select
              value={taskTypeFilter}
              onChange={(value) => {
                setTaskTypeFilter(String(value));
                paging.reset();
              }}
              options={[
                { value: "all", label: L("analytics.allTaskTypes") },
                ...taskTypes.map((taskType) => ({
                  value: taskType,
                  label: runtimeV3TaskTypeLabel(L, taskType),
                })),
              ]}
            />
          </div>
          {runsQuery.isLoading ? (
            <Skeleton active paragraph={{ rows: 8 }} />
          ) : runsQuery.isError ? (
            <Alert
              type="error"
              showIcon
              title={L("analytics.loadFailed")}
              description={userFacingErrorMessage(runsQuery.error, L)}
            />
          ) : filteredRuns.length ? (
            <Table<RuntimeV3RunSummary>
              className="runtime-v3-analytics-table"
              rowKey="run_id"
              size="small"
              columns={columns}
              dataSource={filteredRuns}
              pagination={paging.pagination}
              scroll={{ x: 648 }}
              rowClassName={(run) => run.run_id === selectedRunId ? "runtime-v3-analytics-row selected" : "runtime-v3-analytics-row"}
              onRow={(run) => ({ onClick: () => setSelectedRunId(run.run_id) })}
            />
          ) : (
            <div className="runtime-v3-analytics-empty">
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description={(
                  <span>
                    <strong>{runs.length ? L("analytics.noFilterMatch") : L("analytics.noRuns")}</strong>
                    <Text type="secondary">
                      {runs.length ? L("analytics.noFilterMatchHint") : L("analytics.noRunsHint")}
                    </Text>
                  </span>
                )}
              />
            </div>
          )}
        </section>

        <aside className="panel runtime-v3-analytics-detail">
          <div className="runtime-v3-section-head-row">
            <div>
              <p className="eyebrow">{L("analytics.detailEyebrow")}</p>
              <h2>{L("analytics.detailTitle")}</h2>
            </div>
            {selectedSummary ? (
              <Tag color={runtimeV3ReportStatusTone(selectedSummary.report_status)}>
                {runtimeV3ReportStatusLabel(L, selectedSummary.report_status)}
              </Tag>
            ) : null}
          </div>
          {!selectedRunId || !selectedSummary ? (
            <div className="runtime-v3-analytics-empty">
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description={(
                  <span>
                    <strong>{L("analytics.detailEmpty")}</strong>
                    <Text type="secondary">{L("analytics.detailEmptyHint")}</Text>
                  </span>
                )}
              />
            </div>
          ) : viewQuery.isLoading ? (
            <Skeleton active paragraph={{ rows: 9 }} />
          ) : viewQuery.isError || !view ? (
            <Alert
              type="warning"
              showIcon
              title={L("analytics.detailFailed")}
              description={L("analytics.detailFailedHint")}
            />
          ) : (
            <>
              <div className="runtime-v3-analytics-detail-run">
                <Text strong>{selectedSummary.objective || L("runtimeV3.run.fallbackTitle")}</Text>
                <div className="runtime-v3-tag-row">
                  <Tag color={runtimeV3StatusTone(selectedSummary.status)}>
                    {runtimeV3StatusLabel(L, selectedSummary.status)}
                  </Tag>
                  <Tag>{runtimeV3TaskTypeLabel(L, selectedSummary.task_type)}</Tag>
                </div>
              </div>
              <div className="runtime-v3-analytics-detail-kpis">
                <DetailKpi label={L("analytics.detailEvidence")} value={view.evidence.length} />
                <DetailKpi label={L("runtimeV3.run.metricFindings")} value={view.findings.length} />
                <DetailKpi label={L("analytics.detailClaims")} value={view.claims.length} />
                <DetailKpi label={L("analytics.detailVerdicts")} value={view.verdicts.length} />
                <DetailKpi label={L("analytics.detailArtifacts")} value={view.artifacts.length} />
                <DetailKpi label={L("analytics.metricTurns")} value={selectedSummary.turn_count} />
              </div>
              <section className="runtime-v3-analytics-run-harness">
                <Text strong>{`${L("analytics.runScopeLabel")} · ${L("analytics.harnessTitle")}`}</Text>
                <RunHarnessMetricsCard metrics={view.harness_metrics} />
              </section>
              <Space orientation="vertical" style={{ width: "100%" }}>
                <Button
                  block
                  onClick={() => {
                    rememberSelectedRun(selectedSummary.run_id);
                    onOpenWorkspace?.("project_tasks");
                  }}
                >
                  {L("analytics.openProcess")}
                </Button>
                <Button
                  type="primary"
                  block
                  icon={<FileTextOutlined />}
                  onClick={() => {
                    rememberSelectedRun(selectedSummary.run_id);
                    onOpenWorkspace?.("reports");
                  }}
                >
                  {L("analytics.openSelectedReport")}
                </Button>
              </Space>
              <Breakdown title={L("analytics.evidenceMix")} rows={evidenceMix} />
              <Breakdown title={L("analytics.observationMix")} rows={observationMix} />
              {artifactTypes.length ? <Breakdown title={L("analytics.artifactMix")} rows={artifactTypes} /> : null}
              <FindingPreview findings={view.findings.slice(0, 3)} L={L} />
            </>
          )}
        </aside>
      </div>

      {selectedRunId && selectedSummary ? (
        <RuntimeV3TraceExplorer
          runId={selectedRunId}
          autoRefresh={["planned", "running", "paused"].includes(selectedSummary.status)}
        />
      ) : null}
    </div>
  );
}

function AnalyticsKpi({
  label,
  value,
  tone = "default",
}: {
  label: string;
  value: string;
  tone?: "default" | "ok" | "warn" | "danger";
}) {
  return (
    <div className={`runtime-v3-analytics-kpi ${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function DetailKpi({ label, value }: { label: string; value: number }) {
  return (
    <div className="runtime-v3-analytics-detail-kpi">
      <span>{label}</span>
      <strong>{formatCount(value)}</strong>
    </div>
  );
}

function Breakdown({ title, rows }: { title: string; rows: BreakdownRow[] }) {
  return (
    <section className="runtime-v3-analytics-breakdown">
      <Text strong>{title}</Text>
      {rows.length ? (
        <div className="runtime-v3-analytics-breakdown-list">
          {rows.map((row) => (
            <div className="runtime-v3-analytics-breakdown-row" key={row.key}>
              <span className="runtime-v3-analytics-breakdown-head">
                <span>{row.label}</span>
                <strong>{formatCount(row.count)}</strong>
              </span>
              <Progress percent={row.percent} showInfo={false} size="small" />
            </div>
          ))}
        </div>
      ) : (
        <Text type="secondary">—</Text>
      )}
    </section>
  );
}

function FindingPreview({
  findings,
  L,
}: {
  findings: RuntimeV3Finding[];
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
}) {
  return (
    <section className="runtime-v3-analytics-breakdown">
      <Text strong>{L("analytics.latestFindings")}</Text>
      {findings.length ? (
        <div className="runtime-v3-analytics-findings">
          {findings.map((finding) => (
            <div className="runtime-v3-analytics-finding" key={finding.finding_id}>
              <Text strong>
                {finding.verified_result || finding.title || L("runtimeV3.run.findingFallback")}
              </Text>
              <Text type="secondary">
                {L("runtimeV3.runs.evidenceCount", { count: finding.evidence_ids.length })}
              </Text>
            </div>
          ))}
        </div>
      ) : (
        <Text type="secondary">{L("analytics.noFindings")}</Text>
      )}
    </section>
  );
}

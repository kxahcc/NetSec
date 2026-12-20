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
import { useEffect, useMemo, useState, type ReactNode } from "react";

import { api } from "../../api";
import { WorkspaceOverview } from "../../components/product-workspace";
import {
  formatRuntimeV3Cost,
  runtimeV3CachePercent,
  runtimeV3ObservationKindLabel,
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3RoleLabel,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { rememberSelectedRun } from "../../product/handoff";
import { formatCount } from "../../product/number-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { usePaging } from "../../product/table-paging";
import { formatTimestamp } from "../../product/time-format";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  RuntimeV3Artifact,
  RuntimeV3Evidence,
  RuntimeV3Finding,
  RuntimeV3Observation,
  RuntimeV3RunSummary,
  RuntimeV3RunViewModel,
} from "../../types";
import type { RunAgentTree } from "../../types/product-v3";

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

type HarnessAnomaly = {
  key: string;
  tone: "warning" | "danger" | "info";
  label: string;
};

function hasMeasuredCache(run: RuntimeV3RunSummary): boolean {
  return Number(run.model_calls || 0) > 0 && Number(run.prompt_tokens || 0) > 0;
}

function cachePercent(run: RuntimeV3RunSummary): number {
  return runtimeV3CachePercent(
    Number(run.prompt_tokens || 0),
    Number(run.cached_prompt_tokens || 0),
    Number(run.cache_hit_rate || 0),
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
  const { L } = useI18n();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const projectId = currentProjectId;
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [taskTypeFilter, setTaskTypeFilter] = useState("all");
  const [selectedRunId, setSelectedRunId] = useState("");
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
    queryKey: ["runtime-v3-run-view", selectedRunId],
    queryFn: () => api.runtimeV3Run(selectedRunId) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(selectedRunId),
    retry: false,
    refetchInterval: selectedSummary && ["planned", "running", "paused"].includes(selectedSummary.status)
      ? 2500
      : false,
    refetchIntervalInBackground: true,
  });
  const view = viewQuery.data || null;
  const harness = view?.harness_metrics || null;
  const agentTreeQuery = useQuery({
    queryKey: productQueryKeys.agentTree(selectedRunId),
    queryFn: () => productApi.getRunAgentTree(selectedRunId) as Promise<RunAgentTree>,
    enabled: Boolean(selectedRunId),
    retry: false,
  });

  const totalPrompt = runs.reduce((sum, run) => sum + Number(run.prompt_tokens || 0), 0);
  const totalCached = runs.reduce((sum, run) => sum + Number(run.cached_prompt_tokens || 0), 0);
  const totalCompletion = runs.reduce((sum, run) => sum + Number(run.completion_tokens || 0), 0);
  const totalTokens = totalPrompt + totalCompletion;
  const totalModelCalls = runs.reduce((sum, run) => sum + Number(run.model_calls || 0), 0);
  const totalTurns = runs.reduce((sum, run) => sum + Number(run.turn_count || 0), 0);
  const totalObservations = runs.reduce((sum, run) => sum + Number(run.observation_count || 0), 0);
  const totalEvidence = runs.reduce((sum, run) => sum + Number(run.evidence_count || 0), 0);
  const totalCost = runs.reduce((sum, run) => sum + Number(run.estimated_cost_usd || 0), 0);
  const contractFailures = runs.reduce((sum, run) => sum + Number(run.contract_failure_count || 0), 0);
  const duplicateActions = runs.reduce((sum, run) => sum + Number(run.duplicate_action_count || 0), 0);
  const activeRuns = runs.filter((run) => ["planned", "running", "paused"].includes(run.status)).length;
  const finalReports = runs.filter((run) => run.report_status === "final").length;
  const aggregateCacheMeasured = totalModelCalls > 0 && totalPrompt > 0;
  const aggregateCache = aggregateCacheMeasured ? runtimeV3CachePercent(totalPrompt, totalCached, 0) : null;

  const anomalies = useMemo<HarnessAnomaly[]>(() => {
    if (!selectedSummary) return [];
    const rows: HarnessAnomaly[] = [];
    const contractFailuresForRun = Number(selectedSummary.contract_failure_count || 0);
    if (contractFailuresForRun > 0) {
      rows.push({
        key: "contract",
        tone: "danger",
        label: L("r4.analytics.anomalyContract", { count: contractFailuresForRun }),
      });
    }
    const duplicatesForRun = Number(selectedSummary.duplicate_action_count || 0);
    if (duplicatesForRun > 0) {
      rows.push({
        key: "duplicate",
        tone: "warning",
        label: L("r4.analytics.anomalyDuplicate", { count: duplicatesForRun }),
      });
    }
    const modelCalls = Number(selectedSummary.model_calls || 0);
    const evidenceCount = Number(selectedSummary.evidence_count || 0);
    if (modelCalls >= 3 && evidenceCount === 0) {
      rows.push({
        key: "low-yield",
        tone: "info",
        label: L("r4.analytics.anomalyLowYield", { calls: modelCalls }),
      });
    }
    if (harness) {
      if (harness.status === "failed") {
        rows.push({ key: "gate-failed", tone: "danger", label: L("r4.analytics.anomalyGateFailed") });
      } else if (harness.status === "incomplete") {
        rows.push({ key: "gate-incomplete", tone: "warning", label: L("r4.analytics.anomalyGateIncomplete") });
      }
      if (harness.cache.measured_samples > 0 && harness.cache.overall_cache_hit_rate !== null) {
        const rate = Math.round(Number(harness.cache.overall_cache_hit_rate) * 100);
        if (rate < 90) {
          rows.push({
            key: "cache-low",
            tone: "warning",
            label: L("r4.analytics.anomalyLowCache", { rate }),
          });
        }
      }
      if (harness.cache.missing_telemetry_samples > 0) {
        rows.push({
          key: "cache-missing",
          tone: "info",
          label: L("r4.analytics.cacheMissing", { count: harness.cache.missing_telemetry_samples }),
        });
      }
      if (harness.context.stable_prefix_changes > 0) {
        rows.push({
          key: "prefix",
          tone: "warning",
          label: L("r4.analytics.anomalyPrefix", { count: harness.context.stable_prefix_changes }),
        });
      }
      if (harness.delegation.failed > 0 || harness.delegation.blocked > 0) {
        rows.push({
          key: "delegation",
          tone: "warning",
          label: L("r4.analytics.anomalyDelegation", {
            failed: harness.delegation.failed,
            blocked: harness.delegation.blocked,
          }),
        });
      }
      if (harness.memory.scope_violation_count > 0) {
        rows.push({
          key: "memory",
          tone: "danger",
          label: L("r4.analytics.anomalyMemory", { count: harness.memory.scope_violation_count }),
        });
      }
    }
    return rows;
  }, [L, harness, selectedSummary]);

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
      (kind) => kind,
    ),
    [view?.artifacts],
  );

  const columns: ColumnsType<RuntimeV3RunSummary> = [
    {
      title: L("analytics.column.run"),
      key: "run",
      width: 230,
      render: (_, run) => (
        <div className="runtime-v3-analytics-run-cell">
          <Text strong title={run.objective}>{run.objective || run.run_id}</Text>
          <Text code>{run.run_id}</Text>
        </div>
      ),
    },
    {
      title: L("analytics.column.status"),
      key: "status",
      width: 90,
      render: (_, run) => <Tag color={runtimeV3StatusTone(run.status)}>{runtimeV3StatusLabel(L, run.status)}</Tag>,
    },
    {
      title: L("analytics.column.type"),
      key: "type",
      width: 92,
      render: (_, run) => runtimeV3TaskTypeLabel(L, run.task_type),
    },
    {
      title: L("analytics.column.turns"),
      key: "turns",
      width: 58,
      render: (_, run) => formatCount(run.turn_count),
    },
    {
      title: L("analytics.column.evidence"),
      key: "evidence",
      width: 60,
      render: (_, run) => formatCount(run.evidence_count),
    },
    {
      title: L("analytics.column.report"),
      key: "report",
      width: 86,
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
      render: (_, run) => (
        hasMeasuredCache(run)
          ? `${cachePercent(run)}%`
          : L("r4.analytics.notMeasured")
      ),
    },
    {
      title: L("analytics.column.cost"),
      key: "cost",
      width: 80,
      align: "right",
      render: (_, run) => formatRuntimeV3Cost(Number(run.estimated_cost_usd || 0)),
    },
  ];

  const refresh = () => {
    void runsQuery.refetch();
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
            <Button icon={<ReloadOutlined />} loading={runsQuery.isFetching} onClick={refresh}>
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
            <Select
              value={projectId || undefined}
              placeholder={L("analytics.projectPlaceholder")}
              onChange={(value) => onSelectProject?.(String(value))}
              options={projects.map((project) => ({
                value: project.project_id,
                label: `${project.title || project.project_id} · ${project.config_snapshot.scope_snapshot.allowed_roots[0] || project.project_id}`,
              }))}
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
          <Text type="secondary">{L("analytics.efficiencyHint")}</Text>
        </div>
        <div className="runtime-v3-analytics-kpis">
          <AnalyticsKpi label={L("analytics.metricTurns")} value={formatCount(totalTurns)} />
          <AnalyticsKpi label={L("analytics.metricModelCalls")} value={formatCount(totalModelCalls)} />
          <AnalyticsKpi label={L("analytics.metricTokens")} value={formatCount(totalTokens)} />
          <AnalyticsKpi
            label={L("analytics.metricCache")}
            value={aggregateCache === null ? L("r4.analytics.notMeasured") : `${aggregateCache}%`}
          />
          <AnalyticsKpi label={L("analytics.metricCost")} value={formatRuntimeV3Cost(totalCost)} />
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

      <div className="runtime-v3-analytics-layout">
        <section className="panel runtime-v3-analytics-runs">
          <div className="runtime-v3-section-head-row">
            <div>
              <p className="eyebrow">{L("analytics.runsEyebrow")}</p>
              <h2>{L("analytics.runsTitle")}</h2>
            </div>
            <Text type="secondary">{L("analytics.runsHint")}</Text>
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
              message={L("analytics.loadFailed")}
              description={(runsQuery.error as Error)?.message}
            />
          ) : filteredRuns.length ? (
            <Table<RuntimeV3RunSummary>
              className="runtime-v3-analytics-table"
              rowKey="run_id"
              size="small"
              columns={columns}
              dataSource={filteredRuns}
              pagination={paging.pagination}
              scroll={{ x: 766 }}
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
              message={L("analytics.detailFailed")}
              description={L("analytics.detailFailedHint")}
            />
          ) : (
            <>
              <div className="runtime-v3-analytics-detail-run">
                <Text strong>{selectedSummary.objective || selectedSummary.run_id}</Text>
                <div className="runtime-v3-tag-row">
                  <Tag color={runtimeV3StatusTone(selectedSummary.status)}>
                    {runtimeV3StatusLabel(L, selectedSummary.status)}
                  </Tag>
                  <Tag>{runtimeV3TaskTypeLabel(L, selectedSummary.task_type)}</Tag>
                  <Text code>{selectedSummary.run_id}</Text>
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
              <Button
                type="primary"
                block
                icon={<FileTextOutlined />}
                onClick={() => onOpenWorkspace?.("reports")}
              >
                {L("analytics.openSelectedReport")}
              </Button>
              <Breakdown title={L("analytics.evidenceMix")} rows={evidenceMix} />
              <Breakdown title={L("analytics.observationMix")} rows={observationMix} />
              {artifactTypes.length ? <Breakdown title={L("analytics.artifactMix")} rows={artifactTypes} /> : null}
              <FindingPreview findings={view.findings.slice(0, 3)} L={L} />
            </>
          )}
        </aside>
      </div>

      <HarnessAnalyticsSection
        L={L}
        selectedRunId={selectedRunId}
        summary={selectedSummary}
        view={view}
        viewLoading={viewQuery.isLoading}
        viewFailed={Boolean(
          selectedRunId && (viewQuery.isError || (!viewQuery.isLoading && !view)),
        )}
        anomalies={anomalies}
        agentTree={agentTreeQuery.data || null}
        agentTreeLoading={agentTreeQuery.isLoading}
        agentTreeError={agentTreeQuery.isError}
        onOpenRunTasks={() => {
          if (!selectedRunId) return;
          rememberSelectedRun(selectedRunId);
          onOpenWorkspace?.("project_tasks");
        }}
      />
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
              <Text strong>{finding.title || L("runtimeV3.run.findingFallback")}</Text>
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

function HarnessCard({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <article className="r4-harness-card">
      <Text strong>{title}</Text>
      <div className="r4-harness-card-body">{children}</div>
    </article>
  );
}

function HarnessAnalyticsSection({
  L,
  selectedRunId,
  summary,
  view,
  viewLoading,
  viewFailed,
  anomalies,
  agentTree,
  agentTreeLoading,
  agentTreeError,
  onOpenRunTasks,
}: {
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
  selectedRunId: string;
  summary: RuntimeV3RunSummary | null;
  view: RuntimeV3RunViewModel | null;
  viewLoading: boolean;
  viewFailed: boolean;
  anomalies: HarnessAnomaly[];
  agentTree: RunAgentTree | null;
  agentTreeLoading: boolean;
  agentTreeError: boolean;
  onOpenRunTasks: () => void;
}) {
  if (!selectedRunId || !summary) {
    return (
      <section className="panel span-12 r4-analytics-harness">
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={L("analytics.detailEmptyHint")}
        />
      </section>
    );
  }
  const harness = view?.harness_metrics || null;
  const nodeById = new Map((agentTree?.nodes || []).map((node) => [node.agent_instance_id, node]));
  const depthFor = (node: RunAgentTree["nodes"][number]): number => {
    let depth = 0;
    let parentId = node.parent_agent_instance_id;
    while (parentId && nodeById.has(parentId) && depth < 6) {
      depth += 1;
      parentId = nodeById.get(parentId)?.parent_agent_instance_id || "";
    }
    return depth;
  };
  const cacheRate = harness?.cache.overall_cache_hit_rate;
  const steadyCacheRate = harness?.cache.steady_state_cache_hit_rate;
  const cacheMeasured = Boolean(harness && harness.cache.measured_samples > 0);

  return (
    <section className="panel span-12 r4-analytics-harness">
      <div className="runtime-v3-section-head-row">
        <div>
          <p className="eyebrow">{L("r4.analytics.harnessTitle")}</p>
          <h2>{L("r4.analytics.harnessTitle")}</h2>
        </div>
        <Text type="secondary">{L("r4.analytics.harnessHint")}</Text>
      </div>
      {viewLoading ? (
        <Skeleton active paragraph={{ rows: 6 }} />
      ) : viewFailed || !view ? (
        <Alert type="warning" showIcon message={L("analytics.detailFailed")} description={L("analytics.detailFailedHint")} />
      ) : (
        <>
          <div className="r4-harness-status">
            <Space wrap size={[8, 8]}>
              <Text strong>{L("r4.analytics.harnessStatus")}</Text>
              {harness ? (
                <Tag color={harness.status === "passed" ? "success" : harness.status === "failed" ? "error" : "warning"}>
                  {harness.status === "passed"
                    ? L("r4.analytics.gatePassed")
                    : harness.status === "failed"
                      ? L("r4.analytics.gateFailed")
                      : L("r4.analytics.gateIncomplete")}
                </Tag>
              ) : (
                <Tag>{L("r4.analytics.notMeasured")}</Tag>
              )}
              <Text type="secondary">
                {L("r4.analytics.terminalReason", {
                  reason: summary.terminal_reason || L("r4.analytics.notAvailable"),
                })}
              </Text>
            </Space>
          </div>
          {harness ? (
            <div className="r4-harness-grid">
              <HarnessCard title={L("r4.analytics.cacheTitle")}>
                {cacheMeasured && cacheRate !== null ? (
                  <Text>{L("r4.analytics.cacheMeasured", { rate: Math.round(Number(cacheRate) * 100) })}</Text>
                ) : (
                  <Text type="secondary">{L("r4.analytics.cacheUnmeasured")}</Text>
                )}
                {steadyCacheRate !== null ? (
                  <Text type="secondary">
                    {L("r4.analytics.steadyCache", { rate: Math.round(Number(steadyCacheRate) * 100) })}
                  </Text>
                ) : null}
                {harness.cache.missing_telemetry_samples > 0 ? (
                  <Text type="secondary">
                    {L("r4.analytics.cacheMissing", { count: harness.cache.missing_telemetry_samples })}
                  </Text>
                ) : null}
              </HarnessCard>
              <HarnessCard title={L("r4.analytics.contextTitle")}>
                <Text>
                  {L("r4.analytics.contextSummary", {
                    compactions: harness.context.compaction_count,
                    prefixChanges: harness.context.stable_prefix_changes,
                    generation: harness.context.max_context_generation,
                  })}
                </Text>
                <Text type="secondary">
                  {L("r4.analytics.contextTokens", {
                    max: harness.context.max_prompt_tokens === null
                      ? L("r4.analytics.notAvailable")
                      : formatCount(harness.context.max_prompt_tokens),
                    mean: harness.context.mean_prompt_tokens === null
                      ? L("r4.analytics.notAvailable")
                      : formatCount(harness.context.mean_prompt_tokens),
                  })}
                </Text>
              </HarnessCard>
              <HarnessCard title={L("r4.analytics.delegationTitle")}>
                <Text>
                  {L("r4.analytics.delegationSummary", {
                    requests: harness.delegation.requests,
                    completed: harness.delegation.completed,
                    partial: harness.delegation.partial,
                    blocked: harness.delegation.blocked,
                    failed: harness.delegation.failed,
                  })}
                </Text>
                <Text type="secondary">
                  {L("r4.analytics.delegationRoles", {
                    roles: harness.delegation.distinct_role_count,
                    depth: harness.delegation.max_depth,
                  })}
                </Text>
              </HarnessCard>
              <HarnessCard title={L("r4.analytics.memoryTitle")}>
                <Text>{L("r4.analytics.memorySummary", { violations: harness.memory.scope_violation_count })}</Text>
                <Text type="secondary">
                  {L("r4.analytics.memoryRecords", {
                    project: harness.memory.project_record_samples,
                    session: harness.memory.work_session_record_samples,
                    agent: harness.memory.agent_instance_record_samples,
                  })}
                </Text>
              </HarnessCard>
              <HarnessCard title={L("r4.analytics.recoveryTitle")}>
                <Text>
                  {L("r4.analytics.recoverySummary", {
                    resume: harness.recovery.resume_count,
                    tool: harness.recovery.tool_recovery_count,
                    delegation: harness.recovery.delegation_recovery_count,
                    evaluator: harness.recovery.evaluator_recovery_count,
                  })}
                </Text>
              </HarnessCard>
            </div>
          ) : (
            <Alert type="info" showIcon message={L("r4.analytics.notMeasured")} description={L("r4.analytics.harnessHint")} />
          )}

          <section className="r4-anomaly-panel">
            <Text strong>{L("r4.analytics.anomaliesTitle")}</Text>
            {anomalies.length ? (
              <div className="r4-anomaly-grid">
                {anomalies.map((anomaly) => (
                  <article className={`r4-anomaly-card ${anomaly.tone}`} key={anomaly.key}>
                    <span className="r4-anomaly-dot" />
                    <Text>{anomaly.label}</Text>
                  </article>
                ))}
              </div>
            ) : (
              <Text type="secondary">{L("r4.analytics.noAnomalies")}</Text>
            )}
          </section>

          <div className="r4-agent-evidence-grid">
            <section className="r4-agent-tree-panel">
              <div className="r4-panel-head-row">
                <div>
                  <Text strong>{L("r4.analytics.agentTreeTitle")}</Text>
                  <Text type="secondary" className="r4-section-note">{L("r4.analytics.agentTreeHint")}</Text>
                </div>
                <Button size="small" onClick={onOpenRunTasks}>{L("r4.analytics.openAgentTree")}</Button>
              </div>
              {agentTreeLoading ? (
                <Skeleton active paragraph={{ rows: 3 }} />
              ) : agentTreeError ? (
                <Alert type="warning" showIcon message={L("analytics.detailFailed")} />
              ) : agentTree?.nodes?.length ? (
                <div className="r4-agent-node-list">
                  {agentTree.nodes.map((node) => (
                    <article
                      className="r4-agent-node"
                      key={node.agent_instance_id}
                      style={{ marginLeft: `${Math.min(depthFor(node), 5) * 14}px` }}
                    >
                      <Space wrap size={[4, 4]}>
                        <Tag color={runtimeV3StatusTone(node.status)}>
                          {runtimeV3StatusLabel(L, node.status)}
                        </Tag>
                        <Tag>{runtimeV3RoleLabel(L, node.role)}</Tag>
                        <Tag>{node.preset_id}</Tag>
                        <Text type="secondary">
                          {L("r4.analytics.agentEvidenceCount", { count: node.evidence_count })}
                        </Text>
                      </Space>
                      <Text strong ellipsis={{ tooltip: node.objective }}>
                        {node.objective || node.task_id || node.agent_instance_id}
                      </Text>
                      {node.result_summary ? (
                        <Paragraph ellipsis={{ rows: 2 }}>{node.result_summary}</Paragraph>
                      ) : null}
                    </article>
                  ))}
                </div>
              ) : (
                <Text type="secondary">{L("r4.analytics.agentTreeEmpty")}</Text>
              )}
            </section>

            <section className="r4-evidence-panel">
              <Text strong>{L("r4.analytics.evidenceDrilldown")}</Text>
              {view.evidence.length ? (
                <div className="r4-evidence-list">
                  {view.evidence.slice(0, 5).map((item) => (
                    <article className="r4-evidence-row" key={item.evidence_id}>
                      <Space wrap size={[4, 4]}>
                        <Tag>{runtimeV3ObservationKindLabel(L, item.kind)}</Tag>
                        <Text code className="r4-breakable">{item.target || L("r4.common.notAvailable")}</Text>
                        <Text type="secondary">{formatTimestamp(item.observed_at)}</Text>
                      </Space>
                      {item.summary ? <Paragraph ellipsis={{ rows: 2 }}>{item.summary}</Paragraph> : null}
                    </article>
                  ))}
                </div>
              ) : (
                <Text type="secondary">{L("r4.analytics.noEvidenceDrilldown")}</Text>
              )}
            </section>
          </div>
        </>
      )}
    </section>
  );
}

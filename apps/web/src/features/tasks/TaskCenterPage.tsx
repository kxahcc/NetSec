import {
  AppstoreOutlined,
  FileTextOutlined,
  MessageOutlined,
  ReloadOutlined,
  SearchOutlined,
} from "@ant-design/icons";
import { Button, Empty, Input, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";

import { api } from "../../api";
import { ProjectScopeSwitcher } from "../../components/project-scope-switcher";
import { WorkspaceOverview } from "../../components/product-workspace";
import {
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
} from "../../components/runtime-v3-format";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { Badge, Panel } from "../../components/ui";
import { useI18n } from "../../i18n";
import { projectDisplayTitle, projectTargetLabel } from "../../product/project-presentation";
import { formatTimestamp } from "../../product/time-format";
import { runtimeTaskTone } from "../../ui-format";
import type { EngagementSummary, RuntimeV3RunSummary } from "../../types";

const { Paragraph, Text } = Typography;

type TaskCenterPageProps = {
  L?: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t?: (key: string) => string;
  engagementId?: string;
  engagements?: EngagementSummary[];
  riskModeLabel?: (mode?: string | null) => string;
  projectFilter?: string;
  onProjectFilterChange?: (value: string) => void;
  onSelectEngagement?: (engagementId: string) => void;
  onOpenCockpit?: () => void;
  onRefresh?: () => void;
  onOpenWorkspace?: (workspace: string) => void;
  [key: string]: unknown;
};

export function TaskCenterPage(props: TaskCenterPageProps) {
  const { L } = useI18n();
  const engagements = Array.isArray(props.engagements) ? props.engagements : [];
  const engagementId = props.engagementId || "";
  const rawProjectFilter = String(props.projectFilter || "").trim();
  const projectFilter = rawProjectFilter.toLowerCase() === "all" ? "" : rawProjectFilter.toLowerCase();
  const selectedEngagement = engagements.find((item) => item.engagement_id === engagementId) || null;
  const selectedRunsQuery = useQuery({
    queryKey: ["runtime-v3-runs", "selected", engagementId || "none"],
    queryFn: () => api.runtimeV3Runs(100, engagementId) as Promise<RuntimeV3RunSummary[]>,
    enabled: Boolean(engagementId),
    refetchInterval: 4000,
  });
  const selectedRuns = Array.isArray(selectedRunsQuery.data) ? selectedRunsQuery.data : [];
  const allRunsQuery = useQuery({
    queryKey: ["runtime-v3-runs", "all"],
    queryFn: () => api.runtimeV3Runs(200) as Promise<RuntimeV3RunSummary[]>,
    refetchInterval: 10_000,
    staleTime: 5_000,
  });
  const allRuns = Array.isArray(allRunsQuery.data) ? allRunsQuery.data : [];
  const latestRunByEngagement = useMemo(() => {
    // The API orders runs by updated_at descending, so the first run seen for
    // an engagement is its most recent execution.
    const latest = new Map<string, RuntimeV3RunSummary>();
    for (const run of allRuns) {
      const ownerId = run.engagement_id || "";
      if (ownerId && !latest.has(ownerId)) latest.set(ownerId, run);
    }
    return latest;
  }, [allRuns]);
  const filteredEngagements = engagements.filter((engagement) => {
    if (!projectFilter) return true;
    return `${projectDisplayTitle(engagement)} ${projectTargetLabel(engagement)} ${engagement.engagement_id}`
      .toLowerCase()
      .includes(projectFilter);
  });
  const selectedEvidence = selectedRuns.reduce((total, run) => total + Number(run.evidence_count || 0), 0);
  const selectedActive = selectedRuns.filter((run) => ["planned", "running"].includes(run.status)).length;
  const selectedFinalReports = selectedRuns.filter((run) => run.report_status === "final").length;
  const runMetric = (value: number) => (selectedRunsQuery.isLoading ? "—" : value);
  const latestRun = selectedRuns[0] || null;
  const scopeRoots = selectedEngagement?.scope_snapshot?.allowed_roots || [];

  return (
    <div className="span-12 runtime-v3-page-stack">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.tasks.eyebrow")}
        title={L("runtimeV3.tasks.title")}
        description={L("runtimeV3.tasks.description")}
        metrics={[
          {
            label: L("runtimeV3.tasks.metricProjects"),
            value: engagements.length,
          },
          {
            label: L("runtimeV3.tasks.metricCurrentRuns"),
            value: runMetric(selectedRuns.length),
          },
          {
            label: L("runtimeV3.tasks.metricCurrentEvidence"),
            value: runMetric(selectedEvidence),
          },
          {
            label: L("runtimeV3.tasks.metricCurrentActive"),
            value: runMetric(selectedActive),
          },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} onClick={() => props.onRefresh?.()}>
              {L("runtimeV3.tasks.refresh")}
            </Button>
            <Button type="primary" icon={<MessageOutlined />} onClick={() => props.onOpenCockpit?.()}>
              {L("runtimeV3.tasks.openCockpit")}
            </Button>
          </Space>
        )}
      />

      <ProjectScopeSwitcher
        engagements={engagements}
        selectedEngagementId={engagementId}
        onSelectEngagement={(value) => props.onSelectEngagement?.(value)}
      />

      <Panel
        span="span-5"
        eyebrow={L("runtimeV3.tasks.projectsEyebrow")}
        title={L("runtimeV3.tasks.projectsTitle")}
      >
        <div className="runtime-v3-search-box">
          <Input
            allowClear
            prefix={<SearchOutlined />}
            value={projectFilter ? props.projectFilter : ""}
            placeholder={L("runtimeV3.tasks.filterPlaceholder")}
            onChange={(event) => props.onProjectFilterChange?.(event.target.value)}
          />
        </div>
        {filteredEngagements.length ? (
          <div className="runtime-v3-project-list">
            {filteredEngagements.map((engagement) => {
              const selected = engagement.engagement_id === engagementId;
              const latest = latestRunByEngagement.get(engagement.engagement_id);
              const title = projectDisplayTitle(engagement);
              const target = projectTargetLabel(engagement);
              return (
                <button
                  key={engagement.engagement_id}
                  type="button"
                  className={`runtime-v3-project-card${selected ? " selected" : ""}`}
                  onClick={() => props.onSelectEngagement?.(engagement.engagement_id)}
                >
                  <span className="runtime-v3-project-card-head">
                    <AppstoreOutlined />
                    <strong>{title}</strong>
                    {selected ? <Badge tone="info">{L("runtimeV3.tasks.selectedProject")}</Badge> : null}
                  </span>
                  {title !== `Proj \u00b7 ${target}` ? <Text type="secondary">{target}</Text> : null}
                  <span className="runtime-v3-project-card-foot">
                    {engagement.cancelled ? (
                      <Badge tone="danger">{runtimeV3StatusLabel(L, "cancelled")}</Badge>
                    ) : latest ? (
                      <Badge tone={runtimeTaskTone(latest.status)}>{runtimeV3StatusLabel(L, latest.status)}</Badge>
                    ) : null}
                    {latest ? <Tag>{runtimeV3TaskTypeLabel(L, latest.task_type)}</Tag> : null}
                    <Text type="secondary" style={{ fontSize: 12 }}>{formatTimestamp(engagement.created_at)}</Text>
                  </span>
                </button>
              );
            })}
          </div>
        ) : (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L(engagements.length ? "runtimeV3.tasks.projectsNoMatch" : "runtimeV3.tasks.projectsEmpty")}
          />
        )}
      </Panel>

      <Panel
        span="span-7"
        eyebrow={L("runtimeV3.tasks.projectDetailsEyebrow")}
        title={selectedEngagement ? projectDisplayTitle(selectedEngagement) : L("runtimeV3.tasks.noProject")}
      >
        {selectedEngagement ? (
          <div className="runtime-v3-project-summary">
            <Space wrap>
              <Tag color="blue">Proj</Tag>
              <Text code>{projectTargetLabel(selectedEngagement)}</Text>
              {props.riskModeLabel ? (
                <Tag>{props.riskModeLabel(selectedEngagement.scope_snapshot?.risk_mode)}</Tag>
              ) : null}
              {selectedEngagement.scope_snapshot?.benchmark_mode ? <Tag color="gold">Benchmark</Tag> : null}
              {selectedEngagement.cancelled ? (
                <Tag color="red">{runtimeV3StatusLabel(L, "cancelled")}</Tag>
              ) : null}
            </Space>

            <div className="runtime-v3-metric-strip">
              <div className="runtime-v3-metric">
                <span>{L("runtimeV3.runs.total")}</span>
                <strong>{runMetric(selectedRuns.length)}</strong>
              </div>
              <div className="runtime-v3-metric">
                <span>{L("runtimeV3.runs.active")}</span>
                <strong>{runMetric(selectedActive)}</strong>
              </div>
              <div className="runtime-v3-metric">
                <span>{L("runtimeV3.runs.evidence")}</span>
                <strong>{runMetric(selectedEvidence)}</strong>
              </div>
              <div className="runtime-v3-metric">
                <span>{L("runtimeV3.runs.finalReports")}</span>
                <strong>{runMetric(selectedFinalReports)}</strong>
              </div>
            </div>

            <div className="soft-result-card">
              <Text strong>{L("runtimeV3.tasks.authorizedScope")}</Text>
              <div className="runtime-v3-tag-row">
                {scopeRoots.length ? (
                  scopeRoots.slice(0, 8).map((root) => <Text code key={root}>{root}</Text>)
                ) : (
                  <Text type="secondary">{L("runtimeV3.tasks.noTarget")}</Text>
                )}
              </div>
              <Text type="secondary" style={{ fontSize: 12 }}>
                {L("scope.projectCreatedAt")}: {formatTimestamp(selectedEngagement.created_at)}
              </Text>
            </div>

            {latestRun ? (
              <div className="runtime-v3-record-card">
                <p className="eyebrow">{L("runtimeV3.tasks.latestRun")}</p>
                <Space wrap>
                  <Tag color={runtimeV3StatusTone(latestRun.status)}>
                    {runtimeV3StatusLabel(L, latestRun.status)}
                  </Tag>
                  <Tag>{runtimeV3TaskTypeLabel(L, latestRun.task_type)}</Tag>
                  {latestRun.report_status ? (
                    <Tag color={runtimeV3ReportStatusTone(latestRun.report_status)}>
                      {runtimeV3ReportStatusLabel(L, latestRun.report_status)}
                    </Tag>
                  ) : null}
                </Space>
                <Paragraph ellipsis={{ rows: 2 }} style={{ margin: "8px 0 4px" }}>
                  {latestRun.objective || L("runtimeV3.tasks.noObjective")}
                </Paragraph>
                <Text type="secondary">
                  {L("runtimeV3.runs.turns", { count: latestRun.turn_count })} · {L("runtimeV3.runs.evidenceCount", { count: latestRun.evidence_count })}
                </Text>
              </div>
            ) : (
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description={
                  selectedRunsQuery.isLoading
                    ? L("common.loading")
                    : selectedRunsQuery.isError
                      ? L("runtimeV3.runs.loadFailed")
                      : L("runtimeV3.tasks.projectNoRuns")
                }
              />
            )}

            <Space wrap>
              <Button icon={<MessageOutlined />} onClick={() => props.onOpenCockpit?.()}>
                {L("runtimeV3.tasks.openCockpit")}
              </Button>
              <Button icon={<FileTextOutlined />} onClick={() => props.onOpenWorkspace?.("reports")}>
                {L("runtimeV3.tasks.openReport")}
              </Button>
            </Space>
          </div>
        ) : (
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("runtimeV3.tasks.projectHint")} />
        )}
      </Panel>

      <RuntimeV3RunsPanel engagementId={engagementId} />
    </div>
  );
}

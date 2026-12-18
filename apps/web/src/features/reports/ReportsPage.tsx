import { FolderOpenOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Empty, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";

import { api } from "../../api";
import { Panel } from "../../components/ui";
import { WorkspaceOverview } from "../../components/product-workspace";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { useI18n } from "../../i18n";
import type { Mission, RuntimeV3RunSummary } from "../../types";

const { Paragraph, Text } = Typography;

type ReportsPageProps = {
  L?: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t?: (key: string) => string;
  evidenceCount?: number;
  eventCount?: number;
  reportStatus?: string | null;
  liveEventsEnabled?: boolean;
  missions?: Mission[];
  selectedMissionId?: string;
  currentEngagementId?: string;
  onSelectMission?: (mission: Mission) => Promise<unknown> | unknown;
  onSelectEngagement?: (engagementId: string) => void;
  onSelectReport?: (mission: Mission) => Promise<unknown> | unknown;
  onRefresh?: () => void;
  onOpenWorkspace?: (workspace: string) => void;
  [key: string]: unknown;
};

export function ReportsPage(props: ReportsPageProps) {
  const { L } = useI18n();
  const missions = Array.isArray(props.missions) ? props.missions : [];
  const engagementId = props.currentEngagementId || "";
  const selectedMission = missions.find((item) => item.mission_id === props.selectedMissionId)
    || missions.find((item) => item.engagement_id === engagementId)
    || null;
  const runsQuery = useQuery({
    queryKey: ["runtime-v3-runs", engagementId || "all"],
    queryFn: () => api.runtimeV3Runs(100, engagementId) as Promise<RuntimeV3RunSummary[]>,
    enabled: Boolean(engagementId),
    refetchInterval: 4000,
  });
  const runs = useMemo(() => runsQuery.data || [], [runsQuery.data]);
  const evidenceTotal = runs.reduce((total, run) => total + Number(run.evidence_count || 0), 0);
  const finalReports = runs.filter((run) => run.report_status === "final").length;
  const activeRuns = runs.filter((run) => ["planned", "running", "paused"].includes(run.status)).length;
  const streamLabel = props.liveEventsEnabled
    ? L("runtimeV3.reports.live")
    : L("runtimeV3.reports.paused");

  return (
    <div className="span-12 runtime-v3-page-stack">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.reports.eyebrow")}
        title={L("runtimeV3.reports.title")}
        description={L("runtimeV3.reports.description")}
        metrics={[
          {
            label: L("runtimeV3.runs.total"),
            value: runs.length,
          },
          {
            label: L("runtimeV3.runs.evidence"),
            value: evidenceTotal,
          },
          {
            label: L("runtimeV3.runs.finalReports"),
            value: finalReports,
          },
          {
            label: L("runtimeV3.runs.active"),
            value: activeRuns,
          },
        ]}
        actions={(
          <Space wrap>
            <Button
              icon={<ReloadOutlined />}
              loading={runsQuery.isFetching}
              onClick={() => {
                void runsQuery.refetch();
                props.onRefresh?.();
              }}
            >
              {L("common.refresh")}
            </Button>
            <Button icon={<FolderOpenOutlined />} onClick={() => props.onOpenWorkspace?.("runtime")}>
              {L("runtimeV3.reports.openTaskCenter")}
            </Button>
          </Space>
        )}
      />

      <TaskScopeSwitcher
        selectedMissionId={props.selectedMissionId || ""}
        selectedEngagementId={engagementId}
        onSelectMission={(mission) => void props.onSelectMission?.(mission as Mission)}
        onSelectEngagement={(value) => props.onSelectEngagement?.(value)}
      />

      <section className="panel span-12 runtime-v3-reports-banner">
        <div className="runtime-v3-reports-banner-copy">
          <p className="eyebrow">{L("runtimeV3.reports.scopeEyebrow")}</p>
          <h2>{selectedMission?.title || L("runtimeV3.reports.noMission")}</h2>
          <Paragraph>{L("runtimeV3.reports.canonicalHint")}</Paragraph>
        </div>
        <div className="runtime-v3-reports-banner-status">
          <Tag color={props.liveEventsEnabled ? "green" : "default"}>{streamLabel}</Tag>
          {selectedMission ? <Text code>{selectedMission.mission_id}</Text> : null}
        </div>
      </section>

      {engagementId ? (
        <RuntimeV3RunsPanel engagementId={engagementId} showComposer={false} />
      ) : (
        <Panel span="span-12" eyebrow={L("runtimeV3.reports.eyebrow")} title={L("runtimeV3.reports.noEngagement")}>
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L("runtimeV3.reports.noEngagementHint")}
          />
        </Panel>
      )}
    </div>
  );
}

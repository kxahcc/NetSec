import { FolderOpenOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Descriptions, Empty, Space, Tag, Typography } from "antd";

import { Badge, Panel } from "../../components/ui";
import { WorkspaceOverview } from "../../components/product-workspace";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { useI18n } from "../../i18n";
import type { Mission } from "../../types";

const { Text } = Typography;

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
  const selectedMission = missions.find((item) => item.mission_id === props.selectedMissionId) || null;
  const reportStatusLabel = props.reportStatus === "live_summary"
    ? L("report.lifecycle.live")
    : props.reportStatus
      ? L(`report.lifecycle.status.${props.reportStatus}`)
      : L("runtimeV3.reports.noMission");

  return (
    <div className="span-12 runtime-v3-page-stack">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.reports.eyebrow")}
        title={L("runtimeV3.reports.title")}
        description={L("runtimeV3.reports.description")}
        metrics={[
          {
            label: L("runtimeV3.reports.metricEvidence"),
            value: Number(props.evidenceCount || 0),
          },
          {
            label: L("runtimeV3.reports.metricEvents"),
            value: Number(props.eventCount || 0),
          },
          {
            label: L("runtimeV3.reports.metricReport"),
            value: reportStatusLabel,
          },
          {
            label: L("runtimeV3.reports.metricStream"),
            value: props.liveEventsEnabled ? L("runtimeV3.reports.live") : L("runtimeV3.reports.paused"),
            tone: props.liveEventsEnabled ? "success" : "warn",
            statusLabel: props.liveEventsEnabled ? L("runtimeV3.reports.live") : L("runtimeV3.reports.paused"),
          },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} onClick={() => props.onRefresh?.()}>
              {L("common.refresh")}
            </Button>
            <Button
              icon={<FolderOpenOutlined />}
              onClick={() => props.onOpenWorkspace?.("runtime")}
            >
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

      <Panel
        span="span-12"
        eyebrow={L("runtimeV3.reports.eyebrow")}
        title={L("runtimeV3.reports.canonicalTitle")}
      >
        <div className="runtime-v3-report-scope">
          <div className="runtime-v3-report-scope-copy">
            <Text strong>{selectedMission?.title || L("runtimeV3.reports.noMission")}</Text>
            <Text type="secondary">{L("runtimeV3.reports.canonicalHint")}</Text>
          </div>
          <Descriptions
            size="small"
            column={{ xs: 1, sm: 2, lg: 4 }}
            items={[
              {
                key: "mission",
                label: L("runtimeV3.reports.selectedMission"),
                children: selectedMission?.mission_id || L("runtimeV3.reports.noMission"),
              },
              {
                key: "report",
                label: L("runtimeV3.reports.reportStatus"),
                children: <Tag>{reportStatusLabel}</Tag>,
              },
              {
                key: "evidence",
                label: L("runtimeV3.reports.metricEvidence"),
                children: Number(props.evidenceCount || 0),
              },
              {
                key: "stream",
                label: L("runtimeV3.reports.metricStream"),
                children: (
                  <Badge tone={props.liveEventsEnabled ? "success" : "warn"}>
                    {props.liveEventsEnabled ? L("runtimeV3.reports.live") : L("runtimeV3.reports.paused")}
                  </Badge>
                ),
              },
            ]}
          />
        </div>
      </Panel>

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

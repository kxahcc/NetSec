import { FileTextOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Empty, Space } from "antd";

import { Panel } from "../../components/ui";
import { WorkspaceOverview } from "../../components/product-workspace";
import { RuntimeV3RunPanel } from "../../components/runtime-v3-run-panel";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";

export function HostPage({
  L,
  t,
  onOpenReports,
  onRefresh,
  selectedMissionId,
  onSelectMission,
  onSelectEngagement,
  engagementId,
  runtimeV3RunId,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  onOpenReports: () => void;
  onRefresh: () => void;
  selectedMissionId: string;
  onSelectMission: (mission: {
    mission_id: string;
    mission_type: string;
    title: string;
    engagement_id?: string;
    primary_conversation_id?: string;
  }) => void;
  onSelectEngagement: (engagementId: string) => void;
  engagementId: string;
  runtimeV3RunId?: string;
}) {
  return (
    <div className="span-12 runtime-v3-page-stack">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.host.eyebrow")}
        title={L("runtimeV3.host.title")}
        description={L("runtimeV3.host.description")}
        metrics={[
          {
            label: L("runtimeV3.host.metricMission"),
            value: selectedMissionId ? L("runtimeV3.host.selected") : L("runtimeV3.host.notSelected"),
            hint: selectedMissionId || undefined,
          },
          {
            label: L("runtimeV3.host.metricEngagement"),
            value: engagementId ? L("runtimeV3.host.selected") : L("runtimeV3.host.notSelected"),
            hint: engagementId || undefined,
          },
          {
            label: L("runtimeV3.host.metricRun"),
            value: runtimeV3RunId ? L("runtimeV3.host.selected") : L("runtimeV3.host.notSelected"),
            hint: runtimeV3RunId,
          },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<FileTextOutlined />} onClick={onOpenReports}>
              {L("runtimeV3.host.openReports")}
            </Button>
            <Button icon={<ReloadOutlined />} onClick={onRefresh}>
              {t("common.refresh")}
            </Button>
          </Space>
        )}
      />

      <TaskScopeSwitcher
        selectedMissionId={selectedMissionId}
        selectedEngagementId={engagementId}
        onSelectMission={onSelectMission}
        onSelectEngagement={onSelectEngagement}
      />

      {runtimeV3RunId ? (
        <RuntimeV3RunPanel runId={runtimeV3RunId} />
      ) : (
        <>
          <Panel
            span="span-12"
            eyebrow={L("runtimeV3.host.eyebrow")}
            title={L("runtimeV3.host.noRun")}
          >
            <Empty
              image={Empty.PRESENTED_IMAGE_SIMPLE}
              description={L("runtimeV3.host.noRunHint")}
            />
          </Panel>
          {engagementId ? (
            <RuntimeV3RunsPanel engagementId={engagementId} showComposer={false} />
          ) : null}
        </>
      )}
    </div>
  );
}

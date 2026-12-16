import { FileTextOutlined, ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Space } from "antd";

import { RuntimeV3RunPanel } from "../../components/runtime-v3-run-panel";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { WorkspaceOverview } from "../../components/product-workspace";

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
  onSelectMission: (mission: { mission_id: string; mission_type: string; title: string; engagement_id?: string; primary_conversation_id?: string }) => void;
  onSelectEngagement: (engagementId: string) => void;
  engagementId: string;
  runtimeV3RunId?: string;
}) {
  return (
    <>
      <TaskScopeSwitcher
        selectedMissionId={selectedMissionId}
        selectedEngagementId={engagementId}
        onSelectMission={onSelectMission}
        missionTypes={["host_pentest"]}
        onSelectEngagement={onSelectEngagement}
      />
      <WorkspaceOverview
        eyebrow={L("generated.stage2.59053351")}
        title={L("generated.hostPentestAndProofLoop")}
        description="Runtime V3 owns execution, evidence, approval and terminal state for the selected engagement."
        metrics={[
          {
            label: "Selected mission",
            value: selectedMissionId ? "Selected" : "Not selected",
            hint: selectedMissionId || undefined,
          },
          {
            label: "Engagement",
            value: engagementId ? "Selected" : "Not selected",
            hint: engagementId || undefined,
          },
          {
            label: "Runtime V3 run",
            value: runtimeV3RunId ? "Selected" : "Not selected",
            hint: runtimeV3RunId,
          },
        ]}
        actions={
          <Space wrap>
            <Button icon={<FileTextOutlined />} onClick={onOpenReports}>
              Open reports
            </Button>
            <Button icon={<ReloadOutlined />} onClick={onRefresh}>{t("common.refresh")}</Button>
          </Space>
        }
      />
      {runtimeV3RunId ? (
        <RuntimeV3RunPanel runId={runtimeV3RunId} />
      ) : (
        <Alert
          showIcon
          type="info"
          message="No Runtime V3 host run is selected"
          description="Open Task Center or Agent Cockpit to launch a generic Runtime V3 run, then select its Host task here."
        />
      )}
    </>
  );
}

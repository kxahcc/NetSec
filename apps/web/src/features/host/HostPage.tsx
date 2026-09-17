import { FileTextOutlined, PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import { ObligationBoard } from "../../components/obligation-board";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { WorkspaceOverview } from "../../components/product-workspace";

export function HostPage({
  L,
  t,
  hostRunCount,
  evidenceCount,
  evidenceSyncCount,
  hostModelReady,
  canCreateFromAssets,
  onCreateFromAssets,
  onOpenCockpit,
  onOpenSettings,
  onOpenReports,
  onRefresh,
  selectedMissionId,
  onSelectMission,
  onSelectEngagement,
  engagementId,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  hostRunCount: number;
  evidenceCount: number;
  evidenceSyncCount: number;
  hostModelReady: boolean;
  canCreateFromAssets: boolean;
  onCreateFromAssets: () => void;
  onOpenCockpit: () => void;
  onOpenSettings: () => void;
  onOpenReports: () => void;
  onRefresh: () => void;
  selectedMissionId: string;
  onSelectMission: (mission: { mission_id: string; mission_type: string; title: string; engagement_id?: string; primary_conversation_id?: string }) => void;
  onSelectEngagement: (engagementId: string) => void;
  engagementId: string;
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
        description={L("generated.manageHostRunsCreatedFromApprovedAssetsIncludingLanggraphProofLoopEvidence")}
        metrics={[
          { label: L("generated.hostRuns.78b20f45"), value: String(hostRunCount) },
          { label: L("generated.evidence.fe46ceba"), value: String(evidenceCount) },
          { label: L("generated.evidencePackages"), value: String(evidenceSyncCount) },
          { label: L("generated.model"), value: hostModelReady ? L("generated.ready.557e044f") : L("generated.missing.6ff3317a") },
        ]}
        actions={
          <Space wrap>
            <Button icon={<PlusOutlined />} disabled={!canCreateFromAssets} onClick={onCreateFromAssets}>
              {L("generated.createFromSelectedAssets")}
            </Button>
            {evidenceCount > 0 ? (
              <Button type="primary" icon={<FileTextOutlined />} onClick={onOpenReports}>
                {L("generated.viewReport")}
              </Button>
            ) : null}
            <Button icon={<ReloadOutlined />} onClick={onRefresh}>{t("common.refresh")}</Button>
          </Space>
        }
      />
      {/* The disposal view is the obligation ledger (C26/C52).  The stage-progress /
          channel / work-order panels it replaces were deleted, not hidden: they showed a
          second, coarser story about the same run. */}
      <ObligationBoard engagementId={engagementId} onOpenCockpit={onOpenCockpit} />
    </>
  );
}

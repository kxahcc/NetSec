import { FileTextOutlined, PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";
import type { ComponentProps } from "react";

import { ObligationBoard } from "../../components/obligation-board";
import { HostEvidencePanel, RunRecoveryPanel } from "../../components/host-evidence-board";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { WorkspaceOverview } from "../../components/product-workspace";

type HostEvidencePanelProps = Omit<
  ComponentProps<typeof HostEvidencePanel>,
  "onOpenCockpit" | "onOpenSettings" | "onOpenReports" | "onRetryFromAssets"
>;
type RunRecoveryPanelProps = ComponentProps<typeof RunRecoveryPanel>;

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
  hostEvidenceProps,
  runRecoveryProps,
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
  hostEvidenceProps: HostEvidencePanelProps;
  runRecoveryProps: RunRecoveryPanelProps;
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
      {/* The page reads in the order an operator asks the questions:
          1) what is this run checking (below), 2) what is happening right now and what
          does it need from me, 3) what has it concluded, 4) what produced those
          conclusions, 5) can it be resumed.  The obligation list is the new part -- it is
          what the run works on now; the console and the recovery panel were rebuilt from
          the pre-rework presentation because their readings are unchanged and that
          standard (progressive disclosure, ids behind tooltips, sentences for empty
          states) is the one this page has to meet. */}
      <ObligationBoard engagementId={engagementId} onOpenCockpit={onOpenCockpit} />
      <HostEvidencePanel
        {...hostEvidenceProps}
        onOpenCockpit={onOpenCockpit}
        onOpenSettings={onOpenSettings}
        onOpenReports={onOpenReports}
        onRetryFromAssets={onCreateFromAssets}
      />
      <RunRecoveryPanel {...runRecoveryProps} />
    </>
  );
}

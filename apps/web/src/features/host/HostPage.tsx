import { FileTextOutlined, PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import { ObligationBoard } from "../../components/obligation-board";
import { HostRunEvidencePanel } from "../../components/host-run-evidence";
import { HostRunRecoveryPanel } from "../../components/host-run-recovery";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { WorkspaceOverview } from "../../components/product-workspace";
import type { ComponentProps } from "react";

type RunRecoveryPanelProps = ComponentProps<typeof HostRunRecoveryPanel>;
type HostRunEvidencePanelProps = ComponentProps<typeof HostRunEvidencePanel>;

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
  hostEvidenceProps: HostRunEvidencePanelProps;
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
      {/* The four numbers below are read from the mission selected above, not from the whole
          project: with a Recon mission selected the row read "Host 运行 0" beside a project that
          has host runs (seen in a real browser, 2026-09-20).  The number is right; the scope has
          to be said out loud, so a reader does not take it for a project total. */}
      <WorkspaceOverview
        eyebrow={L("generated.stage2.59053351")}
        title={L("generated.hostPentestAndProofLoop")}
        description={L("generated.manageHostRunsCreatedFromApprovedAssetsIncludingLanggraphProofLoopEvidence")}
        metrics={[
          { label: L("generated.hostRuns.78b20f45"), value: String(hostRunCount) },
          { label: L("ui.projectEvidence"), value: String(evidenceCount) },
          { label: L("generated.evidencePackages"), value: String(evidenceSyncCount) },
          { label: L("generated.model"), value: hostModelReady ? L("generated.ready.557e044f") : L("generated.missing.6ff3317a") },
        ]}
        children={<p className="muted overview-metric-scope">{L("generated.metricsAreForTheSelectedMission")}</p>}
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
      <ObligationBoard
        engagementId={engagementId}
        missionId={selectedMissionId}
        live={["prepared", "running"].includes(String(runRecoveryProps.selectedHostRun?.status || ""))}
        onOpenCockpit={onOpenCockpit}
      />
      <HostRunEvidencePanel {...hostEvidenceProps} />
      <HostRunRecoveryPanel {...runRecoveryProps} />
    </>
  );
}

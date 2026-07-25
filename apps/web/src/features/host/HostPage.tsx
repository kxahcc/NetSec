import type { ComponentProps } from "react";
import { FileTextOutlined, PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import { HostEvidencePanel, RunRecoveryPanel } from "../../components/host-evidence-board";
import { WorkspaceOverview } from "../../components/product-workspace";

type HostEvidencePanelProps = ComponentProps<typeof HostEvidencePanel>;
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
}: {
  L: (zh: string, en: string) => string;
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
}) {
  return (
    <>
      <WorkspaceOverview
        eyebrow={L("阶段二", "Stage 2")}
        title={L("Host 深测与 proof-loop", "Host pentest and proof-loop")}
        description={L(
          "管理从已批准资产生成的 Host run，查看 LangGraph proof-loop、Evidence Judge、checkpoint、恢复和分叉。",
          "Manage Host runs created from approved assets, including LangGraph proof-loop, Evidence Judge, checkpoints, resume and forks.",
        )}
        metrics={[
          { label: L("Host 运行", "Host runs"), value: String(hostRunCount) },
          { label: L("证据", "Evidence"), value: String(evidenceCount) },
          { label: L("证据包", "Evidence packages"), value: String(evidenceSyncCount) },
          { label: L("模型", "Model"), value: hostModelReady ? L("已配置", "Ready") : L("未配置", "Missing") },
        ]}
        actions={
          <Space wrap>
            <Button icon={<PlusOutlined />} disabled={!canCreateFromAssets} onClick={onCreateFromAssets}>
              {L("从所选资产创建", "Create from selected assets")}
            </Button>
            {evidenceCount > 0 ? (
              <Button type="primary" icon={<FileTextOutlined />} onClick={onOpenReports}>
                {L("查看报告", "View report")}
              </Button>
            ) : null}
            <Button icon={<ReloadOutlined />} onClick={onRefresh}>{t("common.refresh")}</Button>
          </Space>
        }
      />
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

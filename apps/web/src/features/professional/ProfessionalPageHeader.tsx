import { PlusOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import { WorkspaceOverview } from "../../components/product-workspace";
import { runtimeV3StatusLabel } from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";

export function ProfessionalPageHeader({
  projectTitle,
  sessionCount,
  runCount,
  activeStatus,
  refreshing,
  onRefresh,
  onNewTask,
}: {
  projectTitle: string;
  sessionCount: number;
  runCount: number | null;
  activeStatus: string;
  refreshing: boolean;
  onRefresh: () => void;
  onNewTask: () => void;
}) {
  const { L } = useI18n();
  return (
    <WorkspaceOverview
      eyebrow={L("r3.professional.eyebrow")}
      title={L("r3.professional.title")}
      description={L("r3.professional.description")}
      metrics={[
        { label: L("r3.context.currentProject"), value: projectTitle },
        { label: L("r3.professional.sessionsTitle"), value: sessionCount },
        {
          label: L("r3.professional.runsTitle"),
          value: runCount == null ? L("g54p.common.selectTask") : runCount,
        },
        {
          label: L("g54p.professional.taskLatestRun"),
          value: activeStatus
            ? runtimeV3StatusLabel(L, activeStatus)
            : runCount == null
              ? L("g54p.common.selectTask")
              : L("r3.agent.notStarted"),
        },
      ]}
      actions={(
        <Space wrap>
          <Button icon={<ReloadOutlined />} loading={refreshing} onClick={onRefresh}>
            {L("r3.common.refresh")}
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={onNewTask}>
            {L("r3.professional.newTask")}
          </Button>
        </Space>
      )}
    />
  );
}

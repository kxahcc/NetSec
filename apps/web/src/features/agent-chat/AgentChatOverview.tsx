import { FolderOpenOutlined, PlusOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import { WorkspaceOverview } from "../../components/product-workspace";
import { useI18n } from "../../i18n";

export function AgentChatOverview({
  projectTitle,
  sessionCount,
  runCount,
  latestRunStatus,
  onNewSession,
  onOpenTasks,
}: {
  projectTitle: string;
  sessionCount: number;
  runCount: number;
  latestRunStatus: string;
  onNewSession: () => void;
  onOpenTasks: () => void;
}) {
  const { L } = useI18n();
  return (
    <WorkspaceOverview
      eyebrow={L("r3.agent.eyebrow")}
      title={L("r3.agent.title")}
      description={L("r3.agent.description")}
      metrics={[
        { label: L("r3.context.currentProject"), value: projectTitle },
        { label: L("r3.agent.sessionsTitle"), value: sessionCount },
        { label: L("r3.agent.runsLabel"), value: runCount },
        { label: L("g54p.agent.sessionLatestRun"), value: latestRunStatus },
      ]}
      actions={(
        <Space wrap>
          <Button icon={<PlusOutlined />} onClick={onNewSession}>
            {L("r3.agent.newSession")}
          </Button>
          <Button icon={<FolderOpenOutlined />} onClick={onOpenTasks}>
            {L("r3.common.openTasks")}
          </Button>
        </Space>
      )}
    />
  );
}

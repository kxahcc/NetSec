import { FolderOpenOutlined, SafetyCertificateOutlined } from "@ant-design/icons";
import { Alert, Button, Select, Space, Tag, Typography } from "antd";

import { useI18n } from "../../i18n";
import type { ProductView } from "../../types/product-v3";
import { resourcePolicySummary } from "./agent-chat-support";
import { AgentRunContextControls, type AgentRunContextControlsProps } from "./AgentRunContextControls";

const { Paragraph, Text } = Typography;

export function AgentAuthorizationCard({
  objective,
  currentProject,
  currentProjectId,
  projects,
  sending,
  onConfirm,
  onSelectProject,
  onOpenProjects,
  onHandoff,
  onCancel,
  runContext,
}: {
  objective: string;
  currentProject: ProductView | null;
  currentProjectId: string;
  projects: ProductView[];
  sending: boolean;
  onConfirm: () => void;
  onSelectProject: (projectId: string) => void;
  onOpenProjects: () => void;
  onHandoff: () => void;
  onCancel: () => void;
  runContext: AgentRunContextControlsProps;
}) {
  const { L } = useI18n();
  const runContextBlocked = runContext.targetContext === "competition" && !runContext.adapterId;
  return (
    <section className="r3-auth-confirm-card" aria-label={L("r3.agent.confirmTitle")}>
      <Text strong>{L("r3.agent.confirmTitle")}</Text>
      <Text type="secondary">{L("r3.agent.confirmHint")}</Text>
      <Paragraph>{objective}</Paragraph>
      {currentProject ? (
        <div className="r3-auth-confirm-scope">
          <Space wrap>
            <Text strong>{currentProject.title}</Text>
            <Tag>{L("r3.projects.riskMode")} · {L(`r3.risk.${currentProject.config_snapshot.scope_snapshot.risk_mode}`)}</Tag>
          </Space>
          <div className="r3-tag-list">
            {currentProject.config_snapshot.scope_snapshot.allowed_roots.map((root) => (
              <Tag key={root}>{root}</Tag>
            ))}
          </div>
          <Text type="secondary">
            {resourcePolicySummary(L, currentProject.config_snapshot.resource_policy)}
          </Text>
        </div>
      ) : (
        <Alert
          type="info"
          showIcon
          title={L("r3.agent.noProjectTitle")}
          description={L("r3.agent.noProjectHint")}
        />
      )}
      <AgentRunContextControls {...runContext} />
      <Space wrap>
        <Button
          type="primary"
          icon={<SafetyCertificateOutlined />}
          loading={sending}
          disabled={!currentProjectId || runContextBlocked}
          onClick={onConfirm}
        >
          {L("r3.agent.confirmRun")}
        </Button>
        {currentProjectId ? (
          <>
            <Select
              aria-label={L("r3.context.selectPlaceholder")}
              value={currentProjectId || undefined}
              placeholder={L("r3.context.selectPlaceholder")}
              options={projects.map((project) => ({ value: project.project_id, label: project.title || project.project_id }))}
              onChange={(value) => onSelectProject(String(value))}
              className="r3-confirm-project-select"
            />
            <Button onClick={onOpenProjects}>{L("r3.common.openProjects")}</Button>
            <Button onClick={onHandoff}>{L("r3.agent.handoffProfessional")}</Button>
          </>
        ) : (
          <Button type="primary" icon={<FolderOpenOutlined />} onClick={onOpenProjects}>
            {L("r3.agent.createProjectToContinue")}
          </Button>
        )}
        <Button onClick={onCancel}>{L("r3.common.cancel")}</Button>
      </Space>
    </section>
  );
}

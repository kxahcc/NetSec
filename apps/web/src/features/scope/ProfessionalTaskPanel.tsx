import { FolderOpenOutlined, PlusOutlined } from "@ant-design/icons";
import { Alert, Button, Select, Space, Tag, Typography } from "antd";
import { useEffect, useState } from "react";

import { RuntimeV3RunComposer } from "../../components/runtime-v3-run-composer";
import { Panel } from "../../components/ui";
import { useI18n } from "../../i18n";
import { projectDisplayTitle, projectTargetLabel } from "../../product/project-presentation";
import type { EngagementSummary } from "../../types";

export function ProfessionalTaskPanel({
  engagements,
  activeEngagement,
  onSelectEngagement,
  onOpenTasks,
}: {
  engagements: EngagementSummary[];
  activeEngagement: EngagementSummary | null;
  onSelectEngagement: (engagementId: string) => void;
  onOpenTasks: (engagementId?: string) => void;
}) {
  const { L } = useI18n();
  const [lastRunId, setLastRunId] = useState("");

  useEffect(() => {
    setLastRunId("");
  }, [activeEngagement?.engagement_id]);

  const activeTitle = activeEngagement ? projectDisplayTitle(activeEngagement) : "";
  const activeTarget = activeEngagement ? projectTargetLabel(activeEngagement) : "";
  const roots = activeEngagement?.scope_snapshot?.allowed_roots || [];
  const visibleRoots = roots.slice(0, 6);

  return (
    <Panel
      id="professional-task-panel"
      className="professional-task-panel"
      eyebrow={L("scope.professionalTasksEyebrow")}
      title={L("scope.professionalTasksTitle")}
      span="span-12"
    >
      <Typography.Paragraph type="secondary" className="runtime-v3-section-description">
        {L("scope.professionalTasksHint")}
      </Typography.Paragraph>

      {engagements.length ? (
        <div className="professional-task-project-row">
          <div className="professional-task-project-copy">
            <Typography.Text type="secondary" className="professional-task-project-label">
              {L("scope.professionalTaskProject")}
            </Typography.Text>
            <strong>
              {activeEngagement ? activeTitle : L("scope.professionalTaskChooseProject")}
            </strong>
            {activeEngagement && activeTitle !== `Proj \u00b7 ${activeTarget}` ? (
              <Typography.Text type="secondary">{activeTarget}</Typography.Text>
            ) : null}
          </div>
          <Space className="professional-task-project-actions" wrap>
            <Select
              aria-label={L("scope.professionalTaskChooseProject")}
              value={activeEngagement?.engagement_id}
              placeholder={L("scope.professionalTaskChooseProject")}
              showSearch
              optionFilterProp="label"
              popupMatchSelectWidth={false}
              options={engagements.map((engagement) => {
                const title = projectDisplayTitle(engagement);
                const target = projectTargetLabel(engagement);
                return {
                  value: engagement.engagement_id,
                  label: title === `Proj \u00b7 ${target}` ? title : `${title} · ${target}`,
                };
              })}
              onChange={(engagementId: string) => {
                if (engagementId && engagementId !== activeEngagement?.engagement_id) {
                  onSelectEngagement(engagementId);
                }
              }}
            />
            {activeEngagement ? (
              <Button
                icon={<FolderOpenOutlined />}
                onClick={() => onOpenTasks(activeEngagement.engagement_id)}
              >
                {L("scope.openInTaskCenter")}
              </Button>
            ) : null}
          </Space>
        </div>
      ) : null}

      {activeEngagement ? (
        <>
          {visibleRoots.length ? (
            <div className="professional-task-scope-tags">
              <Typography.Text type="secondary">
                {L("scope.professionalTaskAuthorizedRoots")}
              </Typography.Text>
              {visibleRoots.map((root) => (
                <Tag key={root}>{root}</Tag>
              ))}
              {roots.length > visibleRoots.length ? (
                <Tag>+{roots.length - visibleRoots.length}</Tag>
              ) : null}
            </div>
          ) : null}

          {lastRunId ? (
            <Alert
              type="success"
              showIcon
              message={L("scope.professionalTaskLaunched")}
              description={L("scope.professionalTaskLaunchedHint", { runId: lastRunId })}
              action={
                <Button
                  size="small"
                  onClick={() => onOpenTasks(activeEngagement.engagement_id)}
                >
                  {L("scope.openInTaskCenter")}
                </Button>
              }
            />
          ) : null}

          <RuntimeV3RunComposer
            engagementId={activeEngagement.engagement_id}
            variant="bare"
            showRoleSelection
            submitLabel={L("scope.professionalTaskStart")}
            initialObjective={activeEngagement.scope_snapshot?.objectives || ""}
            onCreated={setLastRunId}
          />
        </>
      ) : (
        <Alert
          type="info"
          showIcon
          message={
            engagements.length
              ? L("scope.professionalTaskNeedsSelection")
              : L("scope.professionalTaskNeedsProject")
          }
          description={
            engagements.length
              ? L("scope.professionalTaskNeedsSelectionHint")
              : L("scope.professionalTaskNeedsProjectHint")
          }
          action={
            engagements.length ? undefined : (
              <Button
                size="small"
                icon={<PlusOutlined />}
                onClick={() => {
                  document
                    .getElementById("scope-project-create")
                    ?.scrollIntoView({ behavior: "smooth", block: "start" });
                }}
              >
                {L("scope.professionalTaskCreateProject")}
              </Button>
            )
          }
        />
      )}
    </Panel>
  );
}

import {
  AppstoreOutlined,
  FileTextOutlined,
  FolderOpenOutlined,
  MessageOutlined,
  ReloadOutlined,
  SearchOutlined,
} from "@ant-design/icons";
import { Button, Empty, Input, Space, Tag, Typography } from "antd";

import { statusLabel } from "../../components/agent-conversation-labels";
import { Badge, Panel } from "../../components/ui";
import { WorkspaceOverview } from "../../components/product-workspace";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { useI18n } from "../../i18n";
import { projectDisplayTitle, projectTargetLabel } from "../../product/project-presentation";
import type {
  ActionRequest,
  ConversationRecord,
  EngagementSummary,
  Mission,
  MissionDetailResponse,
} from "../../types";

const { Paragraph, Text } = Typography;

type TaskCenterPageProps = {
  L?: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t?: (key: string) => string;
  engagementId?: string;
  engagements?: EngagementSummary[];
  missions?: Mission[];
  missionDetail?: MissionDetailResponse | null;
  selectedMissionId?: string;
  selectedConversationId?: string;
  engagementCatalogLoaded?: boolean;
  missionsLoaded?: boolean;
  actionRequests?: ActionRequest[];
  projectFilter?: string;
  onProjectFilterChange?: (value: string) => void;
  onSelectEngagement?: (engagementId: string) => void;
  onSelectMission?: (mission: Mission, conversationId?: string) => Promise<unknown> | unknown;
  onSelectConversation?: (conversation: ConversationRecord) => Promise<unknown> | unknown;
  onOpenCockpit?: () => void;
  onOpenReport?: (mission: Mission) => Promise<unknown> | unknown;
  onControlProjectLifecycle?: (
    engagementId: string,
    action: "cancel" | "restore",
  ) => Promise<unknown> | unknown;
  onRefresh?: () => void;
  onOpenWorkspace?: (workspace: string) => void;
  [key: string]: unknown;
};

function missionTargetLabel(mission: Mission | undefined): string {
  const target = mission?.target;
  if (!target) return "";
  return [target.url, target.ip, target.domain, target.service]
    .filter(Boolean)
    .join(" · ");
}

export function TaskCenterPage(props: TaskCenterPageProps) {
  const { L } = useI18n();
  const engagements = Array.isArray(props.engagements) ? props.engagements : [];
  const missions = Array.isArray(props.missions) ? props.missions : [];
  const engagementId = props.engagementId || "";
  const selectedMissionId = props.selectedMissionId || "";
  const rawProjectFilter = String(props.projectFilter || "").trim();
  const projectFilter = rawProjectFilter.toLowerCase() === "all" ? "" : rawProjectFilter.toLowerCase();
  const selectedEngagement = engagements.find((item) => item.engagement_id === engagementId) || null;
  const selectedMission = missions.find((item) => item.mission_id === selectedMissionId) || null;
  const projectMissions = missions.filter((item) => item.engagement_id === engagementId);
  const activeMissions = missions.filter((item) => ["planned", "running", "waiting_user"].includes(item.status)).length;
  const pendingActions = (props.actionRequests || []).filter((item) =>
    ["proposed", "waiting_user", "failed"].includes(item.status),
  ).length;
  const filteredEngagements = engagements.filter((engagement) => {
    if (!projectFilter) return true;
    return `${projectDisplayTitle(engagement)} ${projectTargetLabel(engagement)} ${engagement.engagement_id}`
      .toLowerCase()
      .includes(projectFilter);
  });

  return (
    <div className="span-12 runtime-v3-page-stack">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.tasks.eyebrow")}
        title={L("runtimeV3.tasks.title")}
        description={L("runtimeV3.tasks.description")}
        metrics={[
          {
            label: L("runtimeV3.tasks.metricProjects"),
            value: engagements.length,
          },
          {
            label: L("runtimeV3.tasks.metricMissions"),
            value: missions.length,
          },
          {
            label: L("runtimeV3.tasks.metricActive"),
            value: activeMissions,
          },
          {
            label: L("runtimeV3.tasks.metricPending"),
            value: pendingActions,
            tone: pendingActions ? "warn" : "success",
            statusLabel: pendingActions ? L("runtimeV3.tasks.missionStatus") : L("runtimeV3.status.succeeded"),
          },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} onClick={() => props.onRefresh?.()}>
              {L("runtimeV3.tasks.refresh")}
            </Button>
            <Button type="primary" icon={<MessageOutlined />} onClick={() => props.onOpenCockpit?.()}>
              {L("runtimeV3.tasks.openCockpit")}
            </Button>
          </Space>
        )}
      />

      <TaskScopeSwitcher
        selectedMissionId={selectedMissionId}
        selectedEngagementId={engagementId}
        onSelectMission={(mission) => void props.onSelectMission?.(mission as Mission)}
        onSelectEngagement={(value) => props.onSelectEngagement?.(value)}
      />

      <Panel
        span="span-5"
        eyebrow={L("runtimeV3.tasks.projectsEyebrow")}
        title={L("runtimeV3.tasks.projectsTitle")}
      >
        <div className="runtime-v3-search-box">
          <Input
            allowClear
            prefix={<SearchOutlined />}
            value={projectFilter ? props.projectFilter : ""}
            placeholder={L("runtimeV3.tasks.filterPlaceholder")}
            onChange={(event) => props.onProjectFilterChange?.(event.target.value)}
          />
        </div>
        {filteredEngagements.length ? (
          <div className="runtime-v3-project-list">
            {filteredEngagements.map((engagement) => {
              const selected = engagement.engagement_id === engagementId;
              const count = missions.filter((mission) => mission.engagement_id === engagement.engagement_id).length;
              return (
                <button
                  key={engagement.engagement_id}
                  type="button"
                  className={`runtime-v3-project-card${selected ? " selected" : ""}`}
                  onClick={() => props.onSelectEngagement?.(engagement.engagement_id)}
                >
                  <span className="runtime-v3-project-card-head">
                    <AppstoreOutlined />
                    <strong>{projectDisplayTitle(engagement)}</strong>
                    {selected ? <Badge tone="info">{L("runtimeV3.tasks.selectedProject")}</Badge> : null}
                  </span>
                  <Text type="secondary">{projectTargetLabel(engagement)}</Text>
                  <span className="runtime-v3-project-card-foot">
                    <Tag>{L("runtimeV3.tasks.missionCount", { count })}</Tag>
                    {engagement.cancelled ? <Tag color="red">{statusLabel("cancelled", L)}</Tag> : null}
                  </span>
                </button>
              );
            })}
          </div>
        ) : (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L(engagements.length ? "runtimeV3.tasks.projectsNoMatch" : "runtimeV3.tasks.projectsEmpty")}
          />
        )}
      </Panel>

      <Panel
        span="span-7"
        eyebrow={L("runtimeV3.tasks.missionsTitle")}
        title={selectedEngagement ? projectDisplayTitle(selectedEngagement) : L("runtimeV3.tasks.noProject")}
      >
        {projectMissions.length ? (
          <div className="runtime-v3-mission-list">
            {projectMissions.map((mission) => {
              const selected = mission.mission_id === selectedMissionId;
              return (
                <button
                  key={mission.mission_id}
                  type="button"
                  className={`runtime-v3-mission-card${selected ? " selected" : ""}`}
                  onClick={() => void props.onSelectMission?.(mission)}
                >
                  <span className="runtime-v3-mission-card-head">
                    <div>
                      <Text strong>{mission.title || mission.mission_id}</Text>
                      <Text type="secondary" className="runtime-v3-record-id">{mission.mission_id}</Text>
                    </div>
                    <Badge tone={mission.status === "failed" ? "danger" : mission.status === "completed" ? "success" : "info"}>
                      {statusLabel(mission.status, L)}
                    </Badge>
                  </span>
                  <Paragraph ellipsis={{ rows: 2 }}>{mission.objective || L("runtimeV3.tasks.noObjective")}</Paragraph>
                  <span className="runtime-v3-mission-card-meta">
                    <Text type="secondary">{missionTargetLabel(mission) || L("runtimeV3.tasks.noTarget")}</Text>
                    {mission.report_status ? <Tag>{L(`report.lifecycle.status.${mission.report_status}`)}</Tag> : null}
                  </span>
                </button>
              );
            })}
          </div>
        ) : (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("runtimeV3.tasks.missionsEmpty")}</strong>
                <Text type="secondary">{L("runtimeV3.tasks.selectMissionHint")}</Text>
              </span>
            )}
          />
        )}
        {selectedMission ? (
          <div className="runtime-v3-mission-actions">
            <Button icon={<FolderOpenOutlined />} onClick={() => props.onOpenCockpit?.()}>
              {L("runtimeV3.tasks.openCockpit")}
            </Button>
            <Button
              icon={<FileTextOutlined />}
              onClick={() => void props.onOpenReport?.(selectedMission)}
            >
              {L("runtimeV3.tasks.openReport")}
            </Button>
          </div>
        ) : null}
      </Panel>

      <RuntimeV3RunsPanel engagementId={engagementId} />
    </div>
  );
}

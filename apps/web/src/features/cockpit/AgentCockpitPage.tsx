import { FileTextOutlined, FolderOpenOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Descriptions, Empty, Space, Tag, Typography } from "antd";

import { eventTypeLabel, statusLabel } from "../../components/agent-conversation-labels";
import { Panel, Badge } from "../../components/ui";
import { WorkspaceOverview } from "../../components/product-workspace";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { runtimeV3RunIdForTask } from "../../components/runtime-v3-run-panel";
import { useI18n } from "../../i18n";
import { formatTimestamp } from "../../product/time-format";
import type {
  ActionRequest,
  ActionRequestDecision,
  AgentActionCandidate,
  AgentEvent,
  AgentRuntimeTask,
  ConversationRecord,
  Mission,
} from "../../types";

const { Paragraph, Text } = Typography;

type AgentCockpitPageProps = {
  currentEngagementId: string;
  promptValue?: string;
  onPromptChange?: (value: string) => void;
  onTargetOverridesChange?: (values: string[]) => void;
  onPrepareHandoff?: (assetIds: string[]) => void;
  onDecideActionRequest?: (request: ActionRequest, decision: ActionRequestDecision) => void;
  onRetryAgentAction?: (action: AgentActionCandidate) => void;
  onRejectAgentAction?: (action: AgentActionCandidate) => void;
  onOpenWorkspace?: (workspace: string) => void;
  onRefresh?: () => void;
  mission?: Mission | null;
  conversation?: ConversationRecord | null;
  selectedRuntimeTask?: AgentRuntimeTask | null;
  conversationDisplayTitle?: string;
  events?: AgentEvent[];
  modelLabel?: string;
  accessLabel?: string;
  planningStream?: { active: boolean; text: string };
  [key: string]: unknown;
};

function targetSummary(mission: Mission | null | undefined): string {
  const target = mission?.target;
  if (!target) return "";
  return [target.url, target.ip, target.domain, target.service]
    .filter(Boolean)
    .join(" · ") || "";
}

function eventSummary(event: AgentEvent): string {
  const payload = event.payload || {};
  const summary = payload.summary ?? payload.message ?? payload.title;
  return typeof summary === "string" && summary.trim() ? summary.trim() : event.event_type;
}

export function AgentCockpitPage(props: AgentCockpitPageProps) {
  const { L } = useI18n();
  const mission = props.mission || null;
  const conversation = props.conversation || null;
  const linkedRunId = runtimeV3RunIdForTask(props.selectedRuntimeTask);
  const events = Array.isArray(props.events) ? props.events : [];
  const recentEvents = [...events].slice(-5).reverse();
  const title = props.conversationDisplayTitle
    || conversation?.title
    || mission?.title
    || L("runtimeV3.cockpit.titleFallback");
  const objective = mission?.objective || props.promptValue || "";
  const missionTarget = targetSummary(mission);
  const modelLabel = props.modelLabel || L("runtimeV3.run.notAvailable");
  const accessLabel = props.accessLabel || L("runtimeV3.run.notAvailable");

  return (
    <div className="span-12 runtime-v3-page-stack">
      <WorkspaceOverview
        eyebrow={L("runtimeV3.cockpit.eyebrow")}
        title={title}
        description={L("runtimeV3.cockpit.description")}
        metrics={[
          {
            label: L("runtimeV3.cockpit.metricModel"),
            value: modelLabel,
          },
          {
            label: L("runtimeV3.cockpit.metricAccess"),
            value: accessLabel,
          },
          {
            label: L("runtimeV3.cockpit.metricRun"),
            value: linkedRunId
              ? L("runtimeV3.cockpit.linked")
              : L("runtimeV3.cockpit.notLinked"),
            hint: linkedRunId || undefined,
          },
          {
            label: L("runtimeV3.cockpit.metricEvents"),
            value: events.length,
          },
        ]}
        actions={(
          <Space wrap>
            <Button
              icon={<ReloadOutlined />}
              onClick={() => props.onRefresh?.()}
            >
              {L("runtimeV3.cockpit.refresh")}
            </Button>
            <Button
              icon={<FolderOpenOutlined />}
              onClick={() => props.onOpenWorkspace?.("runtime")}
            >
              {L("runtimeV3.cockpit.openTaskCenter")}
            </Button>
            <Button
              icon={<FileTextOutlined />}
              onClick={() => props.onOpenWorkspace?.("reports")}
            >
              {L("runtimeV3.cockpit.openReports")}
            </Button>
          </Space>
        )}
      />

      <Panel
        span="span-7"
        eyebrow={L("runtimeV3.cockpit.missionEyebrow")}
        title={L("runtimeV3.cockpit.missionPanel")}
      >
        {mission ? (
          <div className="runtime-v3-context-body">
            <div className="runtime-v3-context-headline">
              <Text strong>{mission.title || L("runtimeV3.run.fallbackTitle")}</Text>
              <Badge tone={mission.status === "failed" ? "danger" : mission.status === "completed" ? "success" : "info"}>
                {statusLabel(mission.status, L)}
              </Badge>
            </div>
            <Paragraph>{objective || L("runtimeV3.tasks.noObjective")}</Paragraph>
            <Descriptions
              size="small"
              column={{ xs: 1, sm: 2 }}
              items={[
                {
                  key: "target",
                  label: L("runtimeV3.cockpit.missionTarget"),
                  children: missionTarget || L("runtimeV3.tasks.noTarget"),
                },
                {
                  key: "status",
                  label: L("runtimeV3.cockpit.missionStatus"),
                  children: (
                    <Tag color={mission.status === "failed" ? "red" : mission.status === "completed" ? "green" : "blue"}>
                      {statusLabel(mission.status, L)}
                    </Tag>
                  ),
                },
                {
                  key: "conversation",
                  label: L("runtimeV3.cockpit.missionConversation"),
                  children: conversation?.title || L("runtimeV3.cockpit.noMission"),
                },
                {
                  key: "run",
                  label: L("runtimeV3.cockpit.missionRun"),
                  children: linkedRunId || L("runtimeV3.cockpit.notLinked"),
                },
              ]}
            />
            {props.planningStream?.active ? (
              <div className="runtime-v3-planning-stream">
                <span className="loading-dot" />
                <Text>{props.planningStream.text || L("runtimeV3.composer.catalogLoading")}</Text>
              </div>
            ) : null}
          </div>
        ) : (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("runtimeV3.cockpit.noMission")}</strong>
                <Text type="secondary">{L("runtimeV3.cockpit.noMissionHint")}</Text>
              </span>
            )}
          />
        )}
      </Panel>

      <Panel
        span="span-5"
        eyebrow={L("runtimeV3.cockpit.activityEyebrow")}
        title={L("runtimeV3.cockpit.activityPanel")}
      >
        {recentEvents.length ? (
          <div className="runtime-v3-activity-list">
            <Text type="secondary">
              {L("runtimeV3.cockpit.latestEvents", { count: recentEvents.length })}
            </Text>
            {recentEvents.map((event) => (
              <div className="runtime-v3-activity-row" key={event.event_id}>
                <div>
                  <Text strong>{eventSummary(event)}</Text>
                  <Text type="secondary">{eventTypeLabel(event.event_type, L)}</Text>
                </div>
                <Text type="secondary">{formatTimestamp(event.created_at)}</Text>
              </div>
            ))}
          </div>
        ) : (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("runtimeV3.cockpit.noEvents")}</strong>
                <Text type="secondary">{L("runtimeV3.cockpit.activityEmpty")}</Text>
              </span>
            )}
          />
        )}
      </Panel>

      <RuntimeV3RunsPanel engagementId={props.currentEngagementId} />
    </div>
  );
}

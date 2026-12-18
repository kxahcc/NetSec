import { FileTextOutlined, FolderOpenOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Space, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";

import { api } from "../../api";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import { RuntimeV3CockpitWorkspace } from "../../components/runtime-v3-cockpit-workspace";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { runtimeV3RunIdForTask } from "../../components/runtime-v3-run-panel";
import { runtimeV3StatusLabel } from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import type {
  ActionRequest,
  ActionRequestDecision,
  AgentActionCandidate,
  AgentEvent,
  AgentRuntimeTask,
  ConversationRecord,
  Mission,
  RuntimeV3RunSummary,
} from "../../types";

const { Text } = Typography;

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
  modelConfigured?: boolean;
  modelLabel?: string;
  accessLabel?: string;
  planningStream?: { active: boolean; text?: string };
  [key: string]: unknown;
};

export function AgentCockpitPage(props: AgentCockpitPageProps) {
  const { L } = useI18n();
  const mission = props.mission || null;
  const conversation = props.conversation || null;
  const linkedRunId = runtimeV3RunIdForTask(props.selectedRuntimeTask);
  const runsQuery = useQuery({
    queryKey: ["runtime-v3-runs", props.currentEngagementId || "all"],
    queryFn: () => api.runtimeV3Runs(100, props.currentEngagementId) as Promise<RuntimeV3RunSummary[]>,
    enabled: Boolean(props.currentEngagementId),
  });
  const runs = runsQuery.data || [];
  const displayedRun = (linkedRunId ? runs.find((run) => run.run_id === linkedRunId) : undefined)
    || runs.find((run) => ["planned", "running", "paused"].includes(run.status))
    || runs[0]
    || null;
  const title = props.conversationDisplayTitle
    || conversation?.title
    || mission?.title
    || L("runtimeV3.cockpit.titleFallback");
  const modelLabel = props.modelLabel || L("runtimeV3.run.notAvailable");
  const accessLabel = props.accessLabel || L("runtimeV3.run.notAvailable");
  const runHint = (runId?: string) => (runId && runId.length > 18 ? `${runId.slice(0, 18)}…` : runId);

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
            value: displayedRun
              ? runtimeV3StatusLabel(L, displayedRun.status)
              : L("runtimeV3.cockpit.notLinked"),
            hint: runHint(displayedRun?.run_id || linkedRunId) || undefined,
          },
          {
            label: L("runtimeV3.cockpit.metricEvents"),
            value: displayedRun?.observation_count || 0,
          },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} onClick={() => props.onRefresh?.()}>
              {L("runtimeV3.cockpit.refresh")}
            </Button>
            <Button icon={<FolderOpenOutlined />} onClick={() => props.onOpenWorkspace?.("runtime")}>
              {L("runtimeV3.cockpit.openTaskCenter")}
            </Button>
            <Button icon={<FileTextOutlined />} onClick={() => props.onOpenWorkspace?.("reports")}>
              {L("runtimeV3.cockpit.openReports")}
            </Button>
          </Space>
        )}
      />

      <RuntimeV3CockpitWorkspace
        engagementId={props.currentEngagementId}
        linkedRunId={linkedRunId}
        mission={mission}
        conversationTitle={title}
        modelConfigured={props.modelConfigured !== false}
        modelLabel={modelLabel}
        accessLabel={accessLabel}
        planningStream={props.planningStream}
        onOpenWorkspace={props.onOpenWorkspace}
        onRefresh={props.onRefresh}
      />

      <AdvancedSection
        title={<Text strong>{L("runtimeV3.cockpit.manageRuns")}</Text>}
        description={L("runtimeV3.cockpit.manageRunsHint")}
        meta={<Text type="secondary">{L("runtimeV3.cockpit.manageRunsMeta")}</Text>}
      >
        <RuntimeV3RunsPanel engagementId={props.currentEngagementId} showComposer={false} />
      </AdvancedSection>
    </div>
  );
}

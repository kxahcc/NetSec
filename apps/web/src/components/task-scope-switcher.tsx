import { useQuery } from "@tanstack/react-query";
import { Space, Tag, Tooltip, TreeSelect, Typography } from "antd";
import { SwapOutlined } from "@ant-design/icons";

import { api } from "../api";
import { useI18n } from "../i18n";
import { netsecQueryKeys } from "../product/query-keys";
import { STAGE_PREFIX, stagePrefixForMissionType, withStagePrefix } from "../product/stage-labels";

export type MissionOption = {
  mission_id: string;
  mission_type: string;
  title: string;
  engagement_id?: string;
  primary_conversation_id?: string;
};

type EngagementOption = {
  engagement_id: string;
  scope_snapshot?: { allowed_roots?: string[]; title?: string };
  current_phase?: string;
};

export function TaskScopeSwitcher({
  selectedMissionId,
  onSelectMission,
  onSelectEngagement,
  missionTypes,
  selectedEngagementId,
}: {
  selectedMissionId: string;
  onSelectMission: (mission: MissionOption) => void;
  onSelectEngagement?: (engagementId: string) => void;
  missionTypes?: string[];
  selectedEngagementId?: string;
}) {
  const { L } = useI18n();
  const missionsQuery = useQuery({
    queryKey: netsecQueryKeys.global.missions,
    queryFn: () => api.missions() as Promise<{ missions: MissionOption[] }>,
    staleTime: 30_000,
  });
  const engagementsQuery = useQuery({
    queryKey: netsecQueryKeys.global.engagements,
    queryFn: () => api.listEngagements() as Promise<{ engagements?: EngagementOption[] }>,
    staleTime: 30_000,
  });
  const allMissions = missionsQuery.data?.missions || [];
  const engagements = engagementsQuery.data?.engagements || [];
  const missions = missionTypes?.length
    ? allMissions.filter((mission) => missionTypes.includes(mission.mission_type))
    : allMissions;
  const selectedEngagement = selectedEngagementId
    ? engagements.find((item) => item.engagement_id === selectedEngagementId) || null
    : null;
  if (missions.length === 0 && engagements.length === 0) {
    return null;
  }
  const treeData = engagements
    .filter((engagement) => {
      if (!missionTypes?.length) return true;
      if (selectedEngagementId === engagement.engagement_id) return true;
      return missions.some((mission) => mission.engagement_id === engagement.engagement_id);
    })
    .map((engagement) => ({
      value: `eng:${engagement.engagement_id}`,
      title: projectDisplayTitle(engagement),
      children: missions
        .filter((mission) => mission.engagement_id === engagement.engagement_id)
        .map((mission) => ({
          value: `mission:${mission.mission_id}`,
          // Every project/sub-item selector renders the same stage-prefixed
          // label: the raw stored title used to show "Recon"/"Host" on some
          // pages and nothing (or the project name) on others.  `withStagePrefix`
          // strips a stored prefix first, so it cannot double up.
          title: withStagePrefix(mission.mission_type, mission.title),
          type: mission.mission_type,
        })),
    }))
    .filter((node) => !missionTypes?.length || node.children.length || selectedEngagementId === node.value.slice(4));
  const currentMission = missions.find((mission) => mission.mission_id === selectedMissionId) || null;
  const current = currentMission
    ? {
        id: `mission:${currentMission.mission_id}`,
        title: withStagePrefix(currentMission.mission_type, currentMission.title),
        type: stagePrefixForMissionType(currentMission.mission_type),
      }
    : selectedEngagement
      ? {
          id: `eng:${selectedEngagement.engagement_id}`,
          title: projectDisplayTitle(selectedEngagement),
          type: STAGE_PREFIX.project,
        }
      : null;
  const change = (value: string) => {
    if (!value) return;
    if (value.startsWith("mission:")) {
      const mission = missions.find((item) => item.mission_id === value.slice("mission:".length));
      if (mission) onSelectMission(mission);
      return;
    }
    if (value.startsWith("eng:")) {
      const engagement = engagements.find((item) => item.engagement_id === value.slice("eng:".length));
      if (engagement && onSelectEngagement) onSelectEngagement(engagement.engagement_id);
    }
  };
  return (
    <div className="task-scope-switcher panel span-12" style={{ marginBottom: 12 }}>
      <div className="task-scope-switcher-head">
        <Space className="task-scope-switcher-current" size={10}>
          <SwapOutlined style={{ color: "var(--ant-color-primary, #1677ff)", fontSize: 15 }} />
          <span className="muted" style={{ whiteSpace: "nowrap" }}>{L("generated.currentTask")}</span>
          {current ? <Tag color="blue" style={{ marginRight: 0, flexShrink: 0 }}>{current.type}</Tag> : null}
          <Tooltip title={current ? current.title : L("generated.noCurrentTask")}>
            <Typography.Text className="task-scope-switcher-title" strong>
              {current ? current.title : L("generated.noCurrentTask")}
            </Typography.Text>
          </Tooltip>
        </Space>
        <TreeSelect
          className="task-scope-switcher-select"
          size="middle"
          style={{ flex: "0 1 380px", minWidth: 0 }}
          value={current ? current.id : undefined}
          treeData={treeData}
          onChange={(value) => change(String(value))}
          showSearch
          treeNodeFilterProp="title"
          treeDefaultExpandAll
          placeholder={L("generated.switchTask")}
          popupMatchSelectWidth={false}
        />
      </div>
    </div>
  );
}

function projectDisplayTitle(engagement: EngagementOption): string {
  const title = engagement.scope_snapshot?.title?.trim();
  if (title) return title;
  return projLabel(engagement);
}

function projLabel(engagement: EngagementOption): string {
  const roots = engagement.scope_snapshot?.allowed_roots || [];
  const target = roots.length ? roots[0].replace(/^https?:\/\//, "").replace(/\/$/, "") : engagement.engagement_id;
  return `Proj \u00b7 ${target}`;
}

import { useQuery } from "@tanstack/react-query";
import { Select, Space, Tag, Tooltip, Typography } from "antd";
import { SwapOutlined } from "@ant-design/icons";

import { api } from "../api";
import { useI18n } from "../i18n";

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
    queryKey: ["netsec", "missions"],
    queryFn: () => api.missions() as Promise<{ missions: MissionOption[] }>,
    staleTime: 30_000,
  });
  const engagementsQuery = useQuery({
    queryKey: ["netsec", "engagements"],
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
  const options = [
    ...engagements.map((engagement) => ({
      value: engagement.engagement_id,
      label: `${projLabel(engagement)} (${engagement.current_phase || "project"})`,
      group: "project",
    })),
    ...missions.map((mission) => ({
      value: mission.mission_id,
      label: mission.title,
      group: "task",
    })),
  ];
  const currentMission = missions.find((mission) => mission.mission_id === selectedMissionId) || null;
  const current = selectedEngagement
    ? { id: selectedEngagement.engagement_id, title: projLabel(selectedEngagement), type: "Proj" }
    : currentMission
      ? { id: currentMission.mission_id, title: currentMission.title, type: currentMission.mission_type }
      : null;
  const change = (value: string) => {
    const engagement = engagements.find((item) => item.engagement_id === value);
    if (engagement && onSelectEngagement) {
      onSelectEngagement(engagement.engagement_id);
      return;
    }
    const mission = missions.find((item) => item.mission_id === value);
    if (mission) onSelectMission(mission);
  };
  return (
    <div className="task-scope-switcher panel span-12" style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 14, flexWrap: "nowrap" }}>
        <Space size={10} style={{ minWidth: 0, flex: "1 1 auto" }}>
          <SwapOutlined style={{ color: "var(--ant-color-primary, #1677ff)", fontSize: 15 }} />
          <span className="muted" style={{ whiteSpace: "nowrap" }}>{L("generated.currentTask")}</span>
          {current ? <Tag color="blue" style={{ marginRight: 0, flexShrink: 0 }}>{current.type}</Tag> : null}
          <Tooltip title={current ? current.title : L("generated.noCurrentTask")}>
            <Typography.Text strong style={{ display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {current ? current.title : L("generated.noCurrentTask")}
            </Typography.Text>
          </Tooltip>
        </Space>
        <Select
          size="middle"
          style={{ width: 380, flexShrink: 0 }}
          value={current ? current.id : undefined}
          options={options}
          onChange={change}
          showSearch
          optionFilterProp="label"
          placeholder={L("generated.switchTask")}
        />
      </div>
    </div>
  );
}

function projLabel(engagement: EngagementOption): string {
  const roots = engagement.scope_snapshot?.allowed_roots || [];
  const target = roots.length ? roots[0].replace(/^https?:\/\//, "").replace(/\/$/, "") : engagement.engagement_id;
  return `Proj \u00b7 ${target}`;
}


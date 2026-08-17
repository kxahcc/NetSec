import { useQuery } from "@tanstack/react-query";
import { Select, Space, Tag, Tooltip, Typography } from "antd";
import { RadarChartOutlined } from "@ant-design/icons";

import { api } from "../api";
import { useI18n } from "../i18n";

export type MissionOption = {
  mission_id: string;
  mission_type: string;
  title: string;
  engagement_id?: string;
  primary_conversation_id?: string;
};

export function TaskScopeSwitcher({
  selectedMissionId,
  onSelectMission,
  missionTypes,
}: {
  selectedMissionId: string;
  onSelectMission: (mission: MissionOption) => void;
  missionTypes?: string[];
}) {
  const { L } = useI18n();
  const missionsQuery = useQuery({
    queryKey: ["netsec", "missions"],
    queryFn: () => api.missions() as Promise<{ missions: MissionOption[] }>,
    staleTime: 30_000,
  });
  const allMissions = missionsQuery.data?.missions || [];
  const missions = missionTypes?.length
    ? allMissions.filter((mission) => missionTypes.includes(mission.mission_type))
    : allMissions;
  if (missions.length === 0) {
    return null;
  }
  const options = missions.map((mission) => ({
    value: mission.mission_id,
    label: `${mission.title} ? ${mission.mission_type}`,
  }));
  const current = missions.find((mission) => mission.mission_id === selectedMissionId) || missions[0];
  const change = (missionId: string) => {
    const mission = missions.find((item) => item.mission_id === missionId);
    if (mission) onSelectMission(mission);
  };
  return (
    <div className="task-scope-switcher panel span-12" style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
        <Space size={8} wrap>
          <RadarChartOutlined style={{ color: "var(--ant-color-primary, #1677ff)" }} />
          <span className="muted">{L("generated.currentTask")}</span>
          {current.mission_type ? <Tag color="blue">{current.mission_type}</Tag> : null}
          <Tooltip title={current.title}>
            <Typography.Text strong style={{ maxWidth: 420, display: "inline-block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {current.title}
            </Typography.Text>
          </Tooltip>
        </Space>
        <Select
          size="small"
          style={{ minWidth: 280, maxWidth: 520 }}
          value={current.mission_id}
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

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
    label: mission.title,
  }));
  const current = missions.find((mission) => mission.mission_id === selectedMissionId) || missions[0];
  const change = (missionId: string) => {
    const mission = missions.find((item) => item.mission_id === missionId);
    if (mission) onSelectMission(mission);
  };
  return (
    <div className="task-scope-switcher panel span-12" style={{ marginBottom: 12 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 14, flexWrap: "nowrap" }}>
        <Space size={10} style={{ minWidth: 0, flex: "1 1 auto" }}>
          <SwapOutlined style={{ color: "var(--ant-color-primary, #1677ff)", fontSize: 15 }} />
          <span className="muted" style={{ whiteSpace: "nowrap" }}>{L("generated.currentTask")}</span>
          <Tag color="blue" style={{ marginRight: 0, flexShrink: 0 }}>{current.mission_type}</Tag>
          <Tooltip title={current.title}>
            <Typography.Text strong style={{ display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {current.title}
            </Typography.Text>
          </Tooltip>
        </Space>
        <Select
          size="middle"
          style={{ width: 360, flexShrink: 0 }}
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

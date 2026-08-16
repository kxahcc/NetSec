import { useQuery } from "@tanstack/react-query";
import { Select } from "antd";

import { api } from "../api";
import { useI18n } from "../i18n";

export type MissionOption = {
  mission_id: string;
  mission_type: string;
  title: string;
};

export function TaskScopeSwitcher({
  selectedMissionId,
  onSelectMission,
}: {
  selectedMissionId: string;
  onSelectMission: (missionId: string) => void;
}) {
  const { L } = useI18n();
  const missionsQuery = useQuery({
    queryKey: ["netsec", "missions"],
    queryFn: () => api.missions() as Promise<{ missions: MissionOption[] }>,
    staleTime: 30_000,
  });
  const missions = missionsQuery.data?.missions || [];
  if (missions.length === 0) {
    return null;
  }
  const options = missions.map((mission) => ({
    value: mission.mission_id,
    label: mission.title,
  }));
  const current = missions.find((mission) => mission.mission_id === selectedMissionId) || missions[0];
  return (
    <div className="task-scope-switcher" style={{ marginBottom: 12, display: "flex", alignItems: "center", gap: 8 }}>
      <span className="muted">{L("generated.currentTask")}</span>
      <Select
        size="small"
        style={{ minWidth: 280, maxWidth: 560 }}
        value={selectedMissionId || current.mission_id}
        options={options}
        onChange={onSelectMission}
        showSearch
        optionFilterProp="label"
      />
    </div>
  );
}

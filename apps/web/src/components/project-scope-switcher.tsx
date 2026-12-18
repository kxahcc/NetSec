import { SwapOutlined } from "@ant-design/icons";
import { Select, Space, Tag, Tooltip, Typography } from "antd";

import { projectDisplayTitle, projectOptionLabel } from "../product/project-presentation";
import { useI18n } from "../i18n";
import type { EngagementSummary } from "../types";

export function ProjectScopeSwitcher({
  engagements,
  selectedEngagementId,
  onSelectEngagement,
}: {
  engagements: EngagementSummary[];
  selectedEngagementId: string;
  onSelectEngagement?: (engagementId: string) => void;
}) {
  const { L } = useI18n();
  if (!engagements.length) return null;
  const selected = engagements.find((item) => item.engagement_id === selectedEngagementId) || null;
  const options = engagements.map((engagement) => ({
    value: engagement.engagement_id,
    label: projectOptionLabel(engagement),
  }));
  const currentTitle = selected ? projectDisplayTitle(selected) : L("runtimeV3.tasks.noProject");
  return (
    <div className="task-scope-switcher panel span-12" style={{ marginBottom: 12 }}>
      <div className="task-scope-switcher-head">
        <Space className="task-scope-switcher-current" size={10}>
          <SwapOutlined style={{ color: "var(--ant-color-primary, #1677ff)", fontSize: 15 }} />
          <span className="muted" style={{ whiteSpace: "nowrap" }}>{L("runtimeV3.tasks.selectedProject")}</span>
          <Tag color="blue" style={{ marginRight: 0, flexShrink: 0 }}>Proj</Tag>
          <Tooltip title={currentTitle}>
            <Typography.Text className="task-scope-switcher-title" strong>
              {currentTitle}
            </Typography.Text>
          </Tooltip>
        </Space>
        <Select
          className="task-scope-switcher-select"
          size="middle"
          style={{ flex: "0 1 380px", minWidth: 0 }}
          value={selectedEngagementId || undefined}
          options={options}
          showSearch
          optionFilterProp="label"
          placeholder={L("runtimeV3.tasks.noProject")}
          popupMatchSelectWidth={false}
          onChange={(value) => onSelectEngagement?.(String(value))}
        />
      </div>
    </div>
  );
}

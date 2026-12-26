import { InputNumber, Select, Space, Tag, Typography } from "antd";

import { useI18n } from "../../i18n";
import type { RuntimeV3CatalogEnvironment } from "../../types/runtime-v3";

const { Text } = Typography;

export function TaskRunScopeFields({
  environments,
  environmentProfile,
  environmentOptions,
  capabilityPacks,
  packOptions,
  maxSteps,
  maxStepsLimit,
  loading,
  onEnvironmentChange,
  onCapabilityPacksChange,
  onMaxStepsChange,
}: {
  environments: RuntimeV3CatalogEnvironment[];
  environmentProfile: string;
  environmentOptions: Array<{ value: string; label: string }>;
  capabilityPacks: string[];
  packOptions: Array<{ value: string; label: string }>;
  maxSteps?: number;
  maxStepsLimit?: number;
  loading?: boolean;
  onEnvironmentChange: (value: string) => void;
  onCapabilityPacksChange: (value: string[]) => void;
  onMaxStepsChange?: (value: number) => void;
}) {
  const { L } = useI18n();
  const selectedEnvironment = environments.find(
    (item) => item.profile_id === environmentProfile,
  );
  return (
    <div className="task-config-scope">
      <div className="task-config-scope-grid">
        <label className="task-config-field">
          <span>{L("r3.taskConfig.executionEnvironment")}</span>
          <Select
            aria-label={L("r3.taskConfig.executionEnvironment")}
            loading={loading}
            value={environmentProfile || undefined}
            options={environmentOptions}
            onChange={onEnvironmentChange}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.taskConfig.capabilityPacks")}</span>
          <Select
            aria-label={L("r3.taskConfig.capabilityPacks")}
            mode="multiple"
            allowClear
            maxTagCount="responsive"
            loading={loading}
            value={capabilityPacks}
            options={packOptions}
            onChange={(value) => onCapabilityPacksChange(value.map(String))}
          />
        </label>
        {onMaxStepsChange ? (
          <label className="task-config-field task-config-field-compact">
            <span>{L("r3.taskConfig.maxSteps")}</span>
            <InputNumber
              aria-label={L("r3.taskConfig.maxSteps")}
              min={1}
              max={maxStepsLimit || 10000}
              precision={0}
              style={{ width: "100%" }}
              value={maxSteps}
              onChange={(value) => onMaxStepsChange(Number(value || 1))}
            />
          </label>
        ) : null}
      </div>
      {selectedEnvironment ? (
        <div className="task-config-environment-meta">
          <Space size={[6, 6]} wrap>
            {selectedEnvironment.supports_shell ? <Tag>{L("r3.taskConfig.supportsShell")}</Tag> : null}
            {selectedEnvironment.supports_browser ? <Tag>{L("r3.taskConfig.supportsBrowser")}</Tag> : null}
            {selectedEnvironment.supports_persistent_workspace ? <Tag>{L("r3.taskConfig.persistentWorkspace")}</Tag> : null}
          </Space>
          <Text type="secondary">{L("r3.taskConfig.projectPolicyHint")}</Text>
        </div>
      ) : null}
    </div>
  );
}

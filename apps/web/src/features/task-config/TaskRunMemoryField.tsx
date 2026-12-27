import { Select, Typography } from "antd";

import { useI18n } from "../../i18n";
import type { ProductMemoryMode } from "../../types/product-v3";

const { Text } = Typography;
const RANK: Record<ProductMemoryMode, number> = {
  disabled: 0,
  read: 1,
  read_write: 2,
};

export function TaskRunMemoryField({
  value,
  ceiling,
  onChange,
}: {
  value: string;
  ceiling: ProductMemoryMode;
  onChange: (value: "" | ProductMemoryMode) => void;
}) {
  const { L } = useI18n();
  const modes = (["read_write", "read", "disabled"] as ProductMemoryMode[])
    .filter((mode) => RANK[mode] <= RANK[ceiling]);
  return (
    <div className="task-config-scope">
      <label className="task-config-field">
        <span>{L("r3.taskConfig.memoryMode")}</span>
        <Select
          aria-label={L("r3.taskConfig.memoryMode")}
          value={value}
          options={[
            { value: "", label: L("r3.taskConfig.inheritMemory") },
            ...modes.map((mode) => ({
              value: mode,
              label: L(`r3.projects.memory.mode.${mode}`),
            })),
          ]}
          onChange={(next) => onChange(next as "" | ProductMemoryMode)}
        />
      </label>
      <Text type="secondary">{L("r3.taskConfig.memoryModeHint")}</Text>
    </div>
  );
}

import { InputNumber, Typography } from "antd";

import { useI18n } from "../../i18n";

const { Text } = Typography;

export interface TaskRunBudgetValue {
  maxCostUsd: number | null;
  maxUncachedTokens: number | null;
  maxToolCalls: number | null;
}

export function TaskRunBudgetFields({
  value,
  onChange,
}: {
  value: TaskRunBudgetValue;
  onChange: (value: TaskRunBudgetValue) => void;
}) {
  const { L } = useI18n();
  return (
    <div className="task-config-budget">
      <Text type="secondary">{L("r3.taskConfig.budgetHint")}</Text>
      <div className="task-config-scope-grid">
        <label className="task-config-field">
          <span>{L("r3.projects.fieldMaxCost")}</span>
          <InputNumber
            min={0}
            precision={4}
            style={{ width: "100%" }}
            placeholder={L("r3.taskConfig.inheritBudget")}
            value={value.maxCostUsd ?? undefined}
            onChange={(next) => onChange({ ...value, maxCostUsd: next == null ? null : Number(next) })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.projects.fieldMaxUncachedTokens")}</span>
          <InputNumber
            min={1}
            precision={0}
            style={{ width: "100%" }}
            placeholder={L("r3.taskConfig.inheritBudget")}
            value={value.maxUncachedTokens ?? undefined}
            onChange={(next) => onChange({ ...value, maxUncachedTokens: next == null ? null : Number(next) })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.projects.fieldMaxToolCalls")}</span>
          <InputNumber
            min={1}
            precision={0}
            style={{ width: "100%" }}
            placeholder={L("r3.taskConfig.inheritBudget")}
            value={value.maxToolCalls ?? undefined}
            onChange={(next) => onChange({ ...value, maxToolCalls: next == null ? null : Number(next) })}
          />
        </label>
      </div>
    </div>
  );
}

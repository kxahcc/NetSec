import { Button, InputNumber, Space, Typography } from "antd";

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
  const empty = (
    value.maxCostUsd == null
    && value.maxUncachedTokens == null
    && value.maxToolCalls == null
  );
  return (
    <div className="task-config-budget">
      <div className="task-config-budget-head">
        <Space orientation="vertical" size={0}>
          <Text strong>{L("r3.taskConfig.budgetTitle")}</Text>
          <Text type="secondary">{L("r3.taskConfig.budgetHint")}</Text>
        </Space>
        <Button
          type="link"
          size="small"
          disabled={empty}
          onClick={() => onChange({
            maxCostUsd: null,
            maxUncachedTokens: null,
            maxToolCalls: null,
          })}
        >
          {L("r3.taskConfig.restoreBudgetInheritance")}
        </Button>
      </div>
      <div className="task-config-scope-grid">
        <label className="task-config-field">
          <span>{L("r3.taskConfig.maxCost")}</span>
          <InputNumber
            aria-label={L("r3.taskConfig.maxCost")}
            min={0}
            precision={4}
            step={0.05}
            style={{ width: "100%" }}
            placeholder={L("r3.taskConfig.inheritBudget")}
            value={value.maxCostUsd ?? undefined}
            onChange={(next) => onChange({ ...value, maxCostUsd: next == null ? null : Number(next) })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.taskConfig.maxUncachedTokens")}</span>
          <InputNumber
            aria-label={L("r3.taskConfig.maxUncachedTokens")}
            min={1}
            precision={0}
            style={{ width: "100%" }}
            placeholder={L("r3.taskConfig.inheritBudget")}
            value={value.maxUncachedTokens ?? undefined}
            onChange={(next) => onChange({ ...value, maxUncachedTokens: next == null ? null : Number(next) })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.taskConfig.maxToolCalls")}</span>
          <InputNumber
            aria-label={L("r3.taskConfig.maxToolCalls")}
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

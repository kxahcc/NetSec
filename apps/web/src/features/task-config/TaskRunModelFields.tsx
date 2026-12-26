import { Alert, Select, Space, Tag, Typography } from "antd";

import { useI18n } from "../../i18n";
import { formatCount } from "../../product/number-format";
import type { ModelProviderChoicesResponse } from "../../types/system";
import {
  chooseTaskModel,
  taskModelReasoningOptions,
} from "./use-task-model-catalog";

const { Text } = Typography;

export function TaskRunModelFields({
  catalog,
  loading,
  error,
  modelChoiceId,
  reasoningEffort,
  onChange,
}: {
  catalog?: ModelProviderChoicesResponse;
  loading?: boolean;
  error?: Error | null;
  modelChoiceId: string;
  reasoningEffort: string;
  onChange: (patch: { modelChoiceId?: string; reasoningEffort?: string }) => void;
}) {
  const { L } = useI18n();
  const choices = catalog?.choices || [];
  const effectiveChoice = chooseTaskModel(catalog, modelChoiceId);
  const reasoningOptions = taskModelReasoningOptions(effectiveChoice);
  const inheritLabel = effectiveChoice
    ? L("r3.taskConfig.inheritModelLabel", { model: effectiveChoice.label })
    : L("r3.taskConfig.inheritModel");
  const modelOptions = [
    { value: "", label: inheritLabel },
    ...choices.map((choice) => ({
      value: choice.choice_id,
      disabled: !choice.configured,
      label: `${choice.label}${choice.is_default ? ` · ${L("r3.taskConfig.globalDefault")}` : ""}`,
    })),
  ];
  const reasoningEffortOptions = [
    { value: "", label: L("r3.taskConfig.inheritReasoning") },
    ...reasoningOptions.map((value) => ({
      value,
      label: L(`r3.taskConfig.reasoning.${value}`),
    })),
  ];
  return (
    <div className="task-config-model">
      <div className="task-config-model-grid">
        <label className="task-config-field">
          <span>{L("r3.taskConfig.model")}</span>
          <Select
            aria-label={L("r3.taskConfig.model")}
            loading={loading}
            showSearch
            optionFilterProp="label"
            value={modelChoiceId}
            options={modelOptions}
            onChange={(value) => onChange({ modelChoiceId: value, reasoningEffort: "" })}
          />
        </label>
        <label className="task-config-field">
          <span>{L("r3.taskConfig.reasoning")}</span>
          <Select
            aria-label={L("r3.taskConfig.reasoning")}
            value={reasoningEffort}
            disabled={!effectiveChoice?.supports_reasoning}
            options={reasoningEffortOptions}
            onChange={(value) => onChange({ reasoningEffort: value })}
          />
        </label>
      </div>
      {error ? (
        <Alert
          type="warning"
          showIcon
          title={L("r3.taskConfig.modelCatalogFailed")}
          description={L("r3.taskConfig.inheritStillAvailable")}
        />
      ) : null}
      {effectiveChoice ? (
        <div className="task-config-model-meta">
          <Space size={[6, 6]} wrap>
            <Tag>{effectiveChoice.configured ? L("r3.taskConfig.configured") : L("r3.taskConfig.notConfigured")}</Tag>
            {effectiveChoice.supports_reasoning ? <Tag color="blue">{L("r3.taskConfig.reasoningCapable")}</Tag> : null}
            {effectiveChoice.context_window_tokens ? (
              <Tag>{L("r3.taskConfig.contextWindow")}: {formatCount(effectiveChoice.context_window_tokens)}</Tag>
            ) : null}
            {effectiveChoice.max_output_tokens ? (
              <Tag>{L("r3.taskConfig.maxOutput")}: {formatCount(effectiveChoice.max_output_tokens)}</Tag>
            ) : null}
          </Space>
          <Text type="secondary">{L("r3.taskConfig.modelSourceHint")}</Text>
        </div>
      ) : null}
    </div>
  );
}

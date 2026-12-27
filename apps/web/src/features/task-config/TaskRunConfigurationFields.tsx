import { Space, Typography } from "antd";

import { useI18n } from "../../i18n";
import type { ProductMemoryMode } from "../../types/product-v3";
import type { ModelProviderChoicesResponse } from "../../types/system";
import type { RuntimeV3CatalogEnvironment } from "../../types/runtime-v3";
import { TaskRunModelFields } from "./TaskRunModelFields";
import { TaskRunBudgetFields, type TaskRunBudgetValue } from "./TaskRunBudgetFields";
import { TaskRunMemoryField } from "./TaskRunMemoryField";
import { TaskRunScopeFields } from "./TaskRunScopeFields";

const { Text } = Typography;

export interface TaskRunConfigurationFieldsProps {
  modelCatalog?: ModelProviderChoicesResponse;
  modelLoading?: boolean;
  modelError?: Error | null;
  modelChoiceId: string;
  reasoningEffort: string;
  onModelChange: (patch: { modelChoiceId?: string; reasoningEffort?: string }) => void;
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
  budget?: TaskRunBudgetValue;
  onBudgetChange?: (value: TaskRunBudgetValue) => void;
  memoryMode?: string;
  memoryModeCeiling?: ProductMemoryMode;
  onMemoryModeChange?: (value: "" | ProductMemoryMode) => void;
}

export function TaskRunConfigurationFields(props: TaskRunConfigurationFieldsProps) {
  const { L } = useI18n();
  return (
    <section className="task-config-shell" aria-label={L("r3.taskConfig.title")}>
      <div className="task-config-heading">
        <Space orientation="vertical" size={2}>
          <Text strong>{L("r3.taskConfig.title")}</Text>
          <Text type="secondary">{L("r3.taskConfig.description")}</Text>
        </Space>
      </div>
      <TaskRunModelFields
        catalog={props.modelCatalog}
        loading={props.modelLoading}
        error={props.modelError}
        modelChoiceId={props.modelChoiceId}
        reasoningEffort={props.reasoningEffort}
        onChange={props.onModelChange}
      />
      <TaskRunScopeFields
        environments={props.environments}
        environmentProfile={props.environmentProfile}
        environmentOptions={props.environmentOptions}
        capabilityPacks={props.capabilityPacks}
        packOptions={props.packOptions}
        maxSteps={props.maxSteps}
        maxStepsLimit={props.maxStepsLimit}
        loading={props.loading}
        onEnvironmentChange={props.onEnvironmentChange}
        onCapabilityPacksChange={props.onCapabilityPacksChange}
        onMaxStepsChange={props.onMaxStepsChange}
      />
      {props.memoryModeCeiling && props.onMemoryModeChange ? (
        <TaskRunMemoryField
          value={props.memoryMode || ""}
          ceiling={props.memoryModeCeiling}
          onChange={props.onMemoryModeChange}
        />
      ) : null}
      {props.budget && props.onBudgetChange ? (
        <TaskRunBudgetFields
          value={props.budget}
          onChange={props.onBudgetChange}
        />
      ) : null}
    </section>
  );
}

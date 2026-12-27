import { Form } from "antd";
import { useEffect } from "react";

import type { RuntimeV3CatalogEnvironment } from "../../types/runtime-v3";
import type { ProductMemoryMode } from "../../types/product-v3";
import type { ModelProviderChoicesResponse } from "../../types/system";
import { TaskRunConfigurationFields } from "../task-config/TaskRunConfigurationFields";
import { taskModelRoute } from "../task-config/use-task-model-catalog";

export function ProfessionalTaskRunConfiguration({
  environments,
  environmentOptions,
  packOptions,
  modelCatalog,
  modelLoading,
  modelError,
  memoryPolicyCeiling,
}: {
  environments: RuntimeV3CatalogEnvironment[];
  environmentOptions: Array<{ value: string; label: string }>;
  packOptions: Array<{ value: string; label: string }>;
  modelCatalog?: ModelProviderChoicesResponse;
  modelLoading?: boolean;
  modelError?: Error | null;
  memoryPolicyCeiling?: ProductMemoryMode;
}) {
  const form = Form.useFormInstance();
  const modelChoiceId = Form.useWatch("model_choice_id", form) || "";
  const reasoningEffort = Form.useWatch("reasoning_effort", form) || "";
  const environmentProfile = Form.useWatch("environment_profile", form) || "";
  const capabilityPacks: string[] = Form.useWatch("capability_packs", form) || [];
  const maxCostUsd = Form.useWatch("max_cost_usd", form);
  const maxUncachedTokens = Form.useWatch("max_uncached_tokens", form);
  const maxToolCalls = Form.useWatch("max_tool_calls", form);
  const memoryMode = Form.useWatch("memory_mode", form) || "";

  useEffect(() => {
    if (!modelCatalog) return;
    form.setFieldValue(
      "model_route",
      taskModelRoute(modelCatalog, modelChoiceId) || undefined,
    );
  }, [form, modelCatalog, modelChoiceId]);

  return (
    <TaskRunConfigurationFields
      modelCatalog={modelCatalog}
      modelLoading={modelLoading}
      modelError={modelError}
      modelChoiceId={modelChoiceId}
      reasoningEffort={reasoningEffort}
      onModelChange={(patch) => {
        form.setFieldsValue({
          ...(patch.modelChoiceId !== undefined
            ? { model_choice_id: patch.modelChoiceId }
            : {}),
          ...(patch.reasoningEffort !== undefined
            ? { reasoning_effort: patch.reasoningEffort }
            : {}),
        });
      }}
      environments={environments}
      environmentProfile={environmentProfile}
      environmentOptions={environmentOptions}
      capabilityPacks={capabilityPacks}
      packOptions={packOptions}
      onEnvironmentChange={(value) => form.setFieldValue("environment_profile", value)}
      onCapabilityPacksChange={(value) => form.setFieldValue("capability_packs", value)}
      budget={{
        maxCostUsd: typeof maxCostUsd === "number" ? maxCostUsd : null,
        maxUncachedTokens: typeof maxUncachedTokens === "number" ? maxUncachedTokens : null,
        maxToolCalls: typeof maxToolCalls === "number" ? maxToolCalls : null,
      }}
      onBudgetChange={(value) => form.setFieldsValue({
        max_cost_usd: value.maxCostUsd,
        max_uncached_tokens: value.maxUncachedTokens,
        max_tool_calls: value.maxToolCalls,
      })}
      memoryMode={memoryMode}
      memoryModeCeiling={memoryPolicyCeiling}
      onMemoryModeChange={(value) => form.setFieldValue("memory_mode", value)}
    />
  );
}

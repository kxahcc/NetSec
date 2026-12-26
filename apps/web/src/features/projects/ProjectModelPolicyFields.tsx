import { Alert, Form, InputNumber, Select, Space, Tag, Typography } from "antd";
import { useEffect, useMemo, useRef } from "react";

import { useI18n } from "../../i18n";
import { formatCount } from "../../product/number-format";
import type { ProductModelPolicy } from "../../types/product-v3";
import type { ModelProviderChoice } from "../../types/system";
import {
  taskModelChoiceIdForRoute,
  useTaskModelCatalog,
} from "../task-config/use-task-model-catalog";

const { Text } = Typography;

export function ProjectModelPolicyFields({
  initialPolicy,
}: {
  initialPolicy?: ProductModelPolicy | null;
}) {
  const { L } = useI18n();
  const form = Form.useFormInstance();
  const modelCatalog = useTaskModelCatalog();
  const initializedRef = useRef("");
  const allowedIds: string[] = Form.useWatch("allowed_model_choice_ids", form) || [];
  const defaultId = Form.useWatch("default_model_choice_id", form) || "";
  const reasoningEffort = Form.useWatch("project_default_reasoning_effort", form) || "";
  const maxCost = Form.useWatch("project_max_cost_usd", form);
  const maxUncached = Form.useWatch("project_max_uncached_tokens", form);
  const maxToolCalls = Form.useWatch("project_max_tool_calls", form);
  const choices = modelCatalog.choices;

  useEffect(() => {
    const hasRoutePolicy = Boolean(
      initialPolicy?.allowed_model_routes?.length
      || initialPolicy?.default_model_route,
    );
    const key = `${JSON.stringify(initialPolicy || null)}:${hasRoutePolicy ? (modelCatalog.data ? "loaded" : "loading") : "static"}`;
    if (initializedRef.current === key) return;
    initializedRef.current = key;
    form.setFieldsValue({
      allowed_model_choice_ids: (initialPolicy?.allowed_model_routes || [])
        .map((route) => taskModelChoiceIdForRoute(modelCatalog.data, route))
        .filter(Boolean),
      default_model_choice_id: taskModelChoiceIdForRoute(
        modelCatalog.data,
        initialPolicy?.default_model_route,
      ),
      project_default_reasoning_effort: initialPolicy?.default_reasoning_effort || "",
      project_max_cost_usd: initialPolicy?.max_cost_usd,
      project_max_uncached_tokens: initialPolicy?.max_uncached_tokens,
      project_max_tool_calls: initialPolicy?.max_tool_calls,
    });
  }, [form, initialPolicy, modelCatalog.data]);

  useEffect(() => {
    if (allowedIds.length && defaultId && !allowedIds.includes(defaultId)) {
      form.setFieldValue("default_model_choice_id", "");
    }
  }, [allowedIds, defaultId, form]);

  useEffect(() => {
    const allowedChoices = choices.filter((choice) => allowedIds.includes(choice.choice_id));
    const allChoices = allowedChoices.length ? allowedChoices : choices;
    const defaultChoice = allChoices.find((choice) => choice.choice_id === defaultId) || null;
    form.setFieldValue("model_policy", {
      allowed_model_routes: allowedChoices.map((choice) => choice.route),
      default_model_route: defaultChoice?.route || null,
      default_reasoning_effort: defaultChoice ? reasoningEffort : "",
      max_cost_usd: typeof maxCost === "number" ? maxCost : null,
      max_uncached_tokens: typeof maxUncached === "number" ? maxUncached : null,
      max_tool_calls: typeof maxToolCalls === "number" ? maxToolCalls : null,
    });
  }, [allowedIds, choices, defaultId, form, maxCost, maxToolCalls, maxUncached, reasoningEffort]);

  const selectedAllowed = useMemo(
    () => choices.filter((choice) => allowedIds.includes(choice.choice_id)),
    [allowedIds, choices],
  );
  const defaultOptionsSource: ModelProviderChoice[] = selectedAllowed.length ? selectedAllowed : choices;
  const defaultChoice = choices.find((choice) => choice.choice_id === defaultId) || null;
  const reasoningOptions = (defaultChoice?.reasoning_effort_options || []).map((value) => ({
    value,
    label: L(`r3.taskConfig.reasoning.${value}`),
  }));
  useEffect(() => {
    if (
      reasoningEffort
      && defaultChoice
      && !defaultChoice.supports_reasoning
    ) {
      form.setFieldValue("project_default_reasoning_effort", "");
    }
  }, [defaultChoice, form, reasoningEffort]);

  return (
    <div className="r3-project-model-policy">
      <div className="r3-project-form-grid">
        <Form.Item
          name="allowed_model_choice_ids"
          label={L("r3.projects.fieldAllowedModels")}
          extra={L("r3.projects.fieldAllowedModelsHint")}
        >
          <Select
            mode="multiple"
            allowClear
            showSearch
            optionFilterProp="label"
            loading={modelCatalog.loading}
            maxTagCount="responsive"
            options={choices.map((choice) => ({
              value: choice.choice_id,
              disabled: !choice.configured,
              label: `${choice.label}${choice.is_default ? ` · ${L("r3.taskConfig.globalDefault")}` : ""}`,
            }))}
          />
        </Form.Item>
        <Form.Item
          name="default_model_choice_id"
          label={L("r3.projects.fieldDefaultModel")}
          extra={L("r3.projects.fieldDefaultModelHint")}
          rules={allowedIds.length ? [{
            required: true,
            message: L("r3.projects.defaultModelRequired"),
          }] : []}
        >
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            loading={modelCatalog.loading}
            options={defaultOptionsSource.map((choice) => ({
              value: choice.choice_id,
              disabled: !choice.configured,
              label: choice.label,
            }))}
          />
        </Form.Item>
        <Form.Item
          name="project_default_reasoning_effort"
          label={L("r3.projects.fieldDefaultReasoning")}
          extra={defaultChoice
            ? `${L("r3.taskConfig.contextWindow")}: ${formatCount(defaultChoice.context_window_tokens || 0)}`
            : L("r3.projects.fieldDefaultReasoningHint")}
        >
          <Select
            allowClear
            disabled={!defaultChoice?.supports_reasoning}
            options={reasoningOptions}
            placeholder={L("r3.taskConfig.inheritReasoning")}
          />
        </Form.Item>
        <Form.Item
          name="project_max_cost_usd"
          label={L("r3.projects.fieldMaxCost")}
          extra={L("r3.projects.fieldMaxCostHint")}
        >
          <InputNumber min={0} precision={4} style={{ width: "100%" }} />
        </Form.Item>
        <Form.Item name="project_max_uncached_tokens" label={L("r3.projects.fieldMaxUncachedTokens")}>
          <InputNumber min={1} precision={0} style={{ width: "100%" }} />
        </Form.Item>
        <Form.Item name="project_max_tool_calls" label={L("r3.projects.fieldMaxToolCalls")}>
          <InputNumber min={1} precision={0} style={{ width: "100%" }} />
        </Form.Item>
      </div>
      {selectedAllowed.length ? (
        <Space size={[6, 6]} wrap>
          {selectedAllowed.map((choice) => <Tag key={choice.choice_id}>{choice.label}</Tag>)}
        </Space>
      ) : <Text type="secondary">{L("r3.projects.inheritGlobalModelCatalog")}</Text>}
      {modelCatalog.error ? (
        <Alert type="warning" showIcon title={L("r3.taskConfig.modelCatalogFailed")} />
      ) : null}
    </div>
  );
}

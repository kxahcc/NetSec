import { useQuery } from "@tanstack/react-query";
import { AutoComplete, Form, Input, InputNumber, Select, Switch } from "antd";

import { AdvancedSection } from "../../components/product-workspace";
import { api } from "../../api";
import type { ModelPricingResponse } from "../../types";
import type { Locale } from "../../i18n";
import {
  PRODUCT_PROVIDER_PRESETS,
  modelOptionsForProvider,
  pricingModelOptionsForProvider,
  providerFamilyLabel,
  type ApiProviderPreset,
  type ProductProviderPreset,
} from "./settings-support";
import type { ModelForm, RoleModelForm, Translator } from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

type ModelRouteDraft = ModelForm | RoleModelForm;

export type ModelRouteProviderOption = {
  value: string;
  label: string;
};

export function productProviderOptions(): ModelRouteProviderOption[] {
  return PRODUCT_PROVIDER_PRESETS.map((preset) => ({
    value: preset.provider,
    label: preset.label,
  }));
}

export function applyModelProviderPreset<T extends ModelRouteDraft>(
  current: T,
  preset: ProductProviderPreset,
  apiPreset?: ApiProviderPreset,
): T {
  return {
    ...current,
    provider: preset.provider,
    backend: apiPreset?.backend || preset.backend || current.backend || "auto",
    model: preset.defaultModel,
    baseUrl: apiPreset?.default_base_url ?? preset.defaultBaseUrl ?? "",
    apiPath: apiPreset?.default_api_path ?? preset.defaultApiPath ?? "",
    authEnv: apiPreset?.default_auth_env ?? preset.defaultAuthEnv ?? "",
    apiKey: "",
  };
}

export function ModelRouteFields<T extends ModelRouteDraft>({
  t,
  locale,
  value,
  onChange,
  providerOptions,
  backendOptions,
  providerPresetById,
  routeFieldsDisabled = false,
  apiKeyPlaceholder,
  includeBudgetFields = false,
}: {
  t: Translator;
  locale: Locale;
  value: T;
  onChange: (next: T) => void;
  providerOptions: ModelRouteProviderOption[];
  backendOptions: string[];
  providerPresetById: Map<string, ApiProviderPreset>;
  routeFieldsDisabled?: boolean;
  apiKeyPlaceholder?: string;
  includeBudgetFields?: boolean;
}) {
  const preset = PRODUCT_PROVIDER_PRESETS.find((item) => item.provider === value.provider);
  const pricingQuery = useQuery({
    queryKey: ["netsec", "model-pricing"],
    queryFn: () => api.modelPricing() as Promise<ModelPricingResponse>,
    staleTime: 60_000,
  });
  const mergedModels = [
    // Authoritative order: current pricing catalog first, then the currently
    // selected model (so an existing route never loses its value), then the
    // offline static preset list as a fallback when the API is unreachable.
    ...pricingModelOptionsForProvider(value.provider, pricingQuery.data?.models || []),
    value.model || "",
    ...modelOptionsForProvider(value.provider, value.model),
  ].filter((model, index, all) => Boolean(model) && all.indexOf(model) === index);
  const modelOptions = mergedModels.map((model) => ({ value: model, label: model }));
  const requiresApiKey = !["ollama", "recorded_replay"].includes(value.backend)
    && !["ollama", "local", "local_ollama", "vllm", "lmstudio", "recorded_replay"].includes(value.provider);

  function update(patch: Partial<T>) {
    onChange({ ...value, ...patch });
  }

  function updateRole(patch: Partial<RoleModelForm>) {
    onChange({ ...value, ...patch } as T);
  }

  function selectProvider(provider: string) {
    const selectedPreset = PRODUCT_PROVIDER_PRESETS.find((item) => item.provider === provider);
    if (selectedPreset) {
      onChange(applyModelProviderPreset(value, selectedPreset, providerPresetById.get(provider)));
      return;
    }
    update({ provider } as Partial<T>);
  }

  function selectBackend(backend: string) {
    if (backend === "recorded_replay") {
      update({
        provider: "recorded_replay",
        backend,
        model: "recorded-fixture",
        baseUrl: "",
        apiPath: "",
        authEnv: "",
        apiKey: "",
      } as Partial<T>);
      return;
    }
    update({ backend } as Partial<T>);
  }

  return (
    <>
      {"inheritDefault" in value && !("maxContextTokens" in value) ? (
        <Form.Item
          label={t("settings.model.inheritDefault")}
          style={{ marginBottom: 12 }}
        >
          <Switch
            checked={value.inheritDefault !== false}
            disabled={routeFieldsDisabled}
            onChange={(checked) => update({ inheritDefault: checked } as Partial<T>)}
          />
          <span className="settings-field-hint" style={{ marginLeft: 8 }}>
            {t("settings.model.inheritDefaultHint")}
          </span>
        </Form.Item>
      ) : null}
      <SettingsFormGrid>
        <Form.Item label={t("settings.model.provider")}>
          <Select
            showSearch
            disabled={routeFieldsDisabled}
            value={value.provider || undefined}
            optionFilterProp="label"
            options={providerOptions}
            onChange={selectProvider}
          />
        </Form.Item>
        <Form.Item label={t("settings.model.model")}>
          <AutoComplete
            disabled={routeFieldsDisabled}
            value={value.model}
            options={modelOptions}
            filterOption={(input, option) => String(option?.value || "").toLowerCase().includes(input.toLowerCase())}
            onChange={(model) => update({ model } as Partial<T>)}
          >
            <Input />
          </AutoComplete>
        </Form.Item>
        {requiresApiKey ? (
          <Form.Item className="span-field" label="API Key">
            <Input.Password
              disabled={routeFieldsDisabled}
              autoComplete="new-password"
              placeholder={apiKeyPlaceholder || t("settings.model.apiKeyPlaceholder")}
              value={value.apiKey}
              onChange={(event) => update({ apiKey: event.target.value } as Partial<T>)}
            />
          </Form.Item>
        ) : null}
      </SettingsFormGrid>

      <p className="settings-field-hint">
        {t("settings.model.catalogHint")}
        {preset ? ` ${preset.label} · ${preset.defaultModel}` : ""}
      </p>

      <AdvancedSection title={includeBudgetFields ? t("settings.roles.advanced") : t("settings.model.advanced")} className="compact-advanced">
        <SettingsFormGrid>
          <Form.Item label={t("settings.model.providerId")}>
            <Input disabled={routeFieldsDisabled} value={value.provider} onChange={(event) => update({ provider: event.target.value } as Partial<T>)} />
          </Form.Item>
          <Form.Item label={t("settings.model.backend")}>
            <Select
              disabled={routeFieldsDisabled}
              value={value.backend}
              onChange={selectBackend}
              options={backendOptions.map((backend) => ({ value: backend, label: providerFamilyLabel(backend, t) }))}
            />
          </Form.Item>
          <Form.Item label={t("settings.model.authEnv")}>
            <Input disabled={routeFieldsDisabled} value={value.authEnv} onChange={(event) => update({ authEnv: event.target.value } as Partial<T>)} />
          </Form.Item>
          <Form.Item label={t("settings.model.baseUrl")}>
            <Input disabled={routeFieldsDisabled} value={value.baseUrl} onChange={(event) => update({ baseUrl: event.target.value } as Partial<T>)} />
          </Form.Item>
          <Form.Item label={t("settings.model.apiPath")}>
            <Input disabled={routeFieldsDisabled} value={value.apiPath} onChange={(event) => update({ apiPath: event.target.value } as Partial<T>)} />
          </Form.Item>
          {includeBudgetFields && isRoleModelForm(value) ? (
            <>
              <NumberField label={t("settings.roles.temperature")} value={value.temperature} min={0} max={2} step={0.05} onChange={(temperature) => updateRole({ temperature })} />
              <NumberField label={t("settings.roles.maxContext")} value={value.maxContextTokens} min={1024} onChange={(maxContextTokens) => updateRole({ maxContextTokens })} />
              <NumberField label={t("settings.roles.maxOutput")} value={value.maxOutputTokens} min={128} onChange={(maxOutputTokens) => updateRole({ maxOutputTokens })} />
              <NumberField label={t("settings.roles.perRunBudget")} value={value.perRunTokenBudget} min={1024} onChange={(perRunTokenBudget) => updateRole({ perRunTokenBudget })} />
              <NumberField label={t("settings.roles.maxToolCalls")} value={value.maxToolCalls} min={0} onChange={(maxToolCalls) => updateRole({ maxToolCalls })} />
              <Form.Item label={t("settings.roles.clearKey")}>
                <Select
                  value={value.clearApiKey ? "true" : "false"}
                  onChange={(next) => updateRole({ clearApiKey: next === "true" })}
                  options={[
                    { value: "false", label: t("settings.roles.keepKey") },
                    { value: "true", label: t("settings.roles.clearOnSave") },
                  ]}
                />
              </Form.Item>
            </>
          ) : null}
        </SettingsFormGrid>
        {includeBudgetFields && isRoleModelForm(value) ? (
          <>
            <Form.Item label={t("settings.roles.fallbackJson")}>
              <Input.TextArea
                autoSize={{ minRows: 4, maxRows: 10 }}
                spellCheck={false}
                value={value.fallbackChainJson}
                onChange={(event) => updateRole({ fallbackChainJson: event.target.value })}
              />
            </Form.Item>
            <Form.Item label={t("settings.roles.notes")}>
              <Input.TextArea
                autoSize={{ minRows: 2, maxRows: 6 }}
                value={value.notes}
                onChange={(event) => updateRole({ notes: event.target.value })}
              />
            </Form.Item>
          </>
        ) : null}
      </AdvancedSection>
    </>
  );
}

function NumberField({
  label,
  value,
  min,
  max,
  step,
  onChange,
}: {
  label: string;
  value: string;
  min?: number;
  max?: number;
  step?: number;
  onChange: (value: string) => void;
}) {
  return (
    <Form.Item label={label}>
      <InputNumber
        style={{ width: "100%" }}
        min={min}
        max={max}
        step={step}
        value={value === "" ? null : Number(value)}
        onChange={(next) => onChange(next === null ? "" : String(next))}
      />
    </Form.Item>
  );
}

function isRoleModelForm(value: ModelRouteDraft): value is RoleModelForm {
  return "inheritDefault" in value;
}

import { useQuery } from "@tanstack/react-query";
import { AutoComplete, Form, Input, InputNumber, Select, Switch } from "antd";

import { AdvancedSection } from "../../components/product-workspace";
import { api } from "../../api";
import type { ModelCatalogResponse, ModelProviderCapabilityCatalog } from "../../types";
import type { Locale } from "../../i18n";
import {
  PRODUCT_PROVIDER_PRESETS,
  modelOptionsForProvider,
  providerFamilyLabel,
  type ApiProviderPreset,
  type ProductProviderPreset,
} from "./settings-support";
import type { ModelForm, RoleModelForm, Translator } from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

type ModelRouteDraft = ModelForm | RoleModelForm;

const MODEL_CATALOG_SOURCE_KEYS: Record<string, string> = {
  operator_model_pricing: "settings.model.source.operatorModelPricing",
  netsec_operator_override: "settings.model.source.operatorOverride",
  litellm_model_cost: "settings.model.source.litellmModelCost",
  static: "settings.model.source.static",
};

function modelCatalogSourceLabel(t: Translator, source: string): string {
  const raw = String(source || "").trim();
  const key = MODEL_CATALOG_SOURCE_KEYS[raw];
  return key ? t(key) : t("settings.model.source.unknown");
}

export type ModelRouteProviderOption = {
  value: string;
  label: string;
};

export function productProviderOptions(
  capabilities?: ModelProviderCapabilityCatalog | null,
): ModelRouteProviderOption[] {
  const options = new Map<string, ModelRouteProviderOption>();
  PRODUCT_PROVIDER_PRESETS.forEach((preset) => {
    options.set(preset.provider, { value: preset.provider, label: preset.label });
  });
  (capabilities?.presets || []).forEach((preset) => {
    if (!options.has(preset.provider)) {
      options.set(preset.provider, { value: preset.provider, label: preset.label });
    }
  });
  return [...options.values()];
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

export function applyProviderSelection<T extends ModelRouteDraft>(
  current: T,
  provider: string,
  apiPreset?: ApiProviderPreset,
): T {
  const preset = PRODUCT_PROVIDER_PRESETS.find((item) => item.provider === provider);
  if (preset) {
    return applyModelProviderPreset(current, preset, apiPreset);
  }
  return {
    ...current,
    provider,
    backend: apiPreset?.backend || "litellm",
    model: "",
    baseUrl: apiPreset?.default_base_url || "",
    apiPath: apiPreset?.default_api_path || "",
    authEnv: apiPreset?.default_auth_env || "",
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
  const catalogQuery = useQuery({
    queryKey: ["netsec", "model-catalog", value.provider],
    queryFn: () => api.modelProviderModels({ provider: value.provider, limit: 300 }) as Promise<ModelCatalogResponse>,
    enabled: Boolean(value.provider && value.provider !== "recorded_replay"),
    staleTime: 60_000,
  });
  const catalogModels = catalogQuery.data?.models || [];
  const selectedFromList = catalogModels.find((entry) => entry.model === value.model) || null;
  const selectedCatalogQuery = useQuery({
    queryKey: ["netsec", "model-catalog-entry", value.provider, value.model],
    queryFn: () => api.modelProviderModels({ provider: value.provider, query: value.model, limit: 8 }) as Promise<ModelCatalogResponse>,
    enabled: Boolean(value.provider && value.model && !selectedFromList && value.provider !== "recorded_replay"),
    staleTime: 60_000,
  });
  const selectedCatalog = selectedFromList
    || (selectedCatalogQuery.data?.models || []).find((entry) => entry.model === value.model)
    || null;
  const mergedModels = [
    // Live LiteLLM-backed catalog first, then the currently selected model so
    // an existing route never loses its value. Static presets remain only as an
    // offline fallback when the catalog API is unavailable.
    ...catalogModels.map((entry) => entry.model),
    value.model || "",
    ...(catalogQuery.isError ? modelOptionsForProvider(value.provider, value.model) : []),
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
    onChange(applyProviderSelection(value, provider, providerPresetById.get(provider)));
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
      </p>
      {selectedCatalog ? (
        <div className="model-catalog-card">
          <div className="model-catalog-quickfacts">
            {selectedCatalog.context_window_tokens ? (
              <span>{t("settings.model.contextWindow")}: {formatTokenCount(selectedCatalog.context_window_tokens)}</span>
            ) : null}
            {selectedCatalog.max_output_tokens ? (
              <span>{t("settings.model.maxOutput")}: {formatTokenCount(selectedCatalog.max_output_tokens)}</span>
            ) : null}
            {selectedCatalog.input_cost_per_million !== null ? (
              <span>{t("settings.model.inputPrice")}: ${selectedCatalog.input_cost_per_million.toFixed(3)}</span>
            ) : null}
            {selectedCatalog.output_cost_per_million !== null ? (
              <span>{t("settings.model.outputPrice")}: ${selectedCatalog.output_cost_per_million.toFixed(3)}</span>
            ) : null}
            {selectedCatalog.cache_read_cost_per_million !== null ? (
              <span>{t("settings.model.cachePrice")}: ${selectedCatalog.cache_read_cost_per_million.toFixed(4)}</span>
            ) : null}
            {selectedCatalog.supports_prompt_cache ? <span>{t("settings.model.promptCacheSupported")}</span> : null}
            {selectedCatalog.supports_reasoning ? <span>{t("settings.model.reasoningSupported")}</span> : null}
          </div>
          {(() => {
            const source = selectedCatalog.pricing_source || selectedCatalog.metadata_source;
            return <small title={source}>{modelCatalogSourceLabel(t, source)}</small>;
          })()}
        </div>
      ) : value.model && value.provider !== "recorded_replay" ? (
        <p className="settings-field-hint">{t("settings.model.catalogUnlisted")}</p>
      ) : null}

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

function formatTokenCount(value: number): string {
  if (value >= 1_000_000) return `${Math.round((value / 1_000_000) * 10) / 10}M`;
  if (value >= 1_000) return `${Math.round((value / 1_000) * 10) / 10}K`;
  return String(value);
}

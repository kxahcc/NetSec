import { Button, Form, Input, Select, Space } from "antd";

import { Badge, Panel } from "../../components/ui";
import { AdvancedSection } from "../../components/product-workspace";
import type { Locale } from "../../i18n";
import type { ModelAgentRole, ModelProviderCapabilityCatalog, ModelProviderCheckResponse, ModelProviderStatus, RoleModelProviderStatus } from "../../types";
import { MODEL_AGENT_ROLES, PRODUCT_PROVIDER_PRESETS, ROLE_LABELS, providerFamilyLabel, roleDescription, roleProfileTone, routeSelectionLabel, settingsActionLabel, type ProductProviderPreset } from "./settings-support";
import { ModelProviderCheckSummary, RoleAdvancedFields, RoleProfileSummary, getBackendOptions, getProviderPresetMap } from "./settings-detail-panels";
import type { L10n, ModelForm, RoleModelForm, RunAction, SettingsPageProps } from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

export function ModelProviderSettings({
  L,
  locale,
  modelProvider,
  modelProviderCapabilities,
  modelProviderCheck,
  modelForm,
  setModelForm,
  runAction,
  saveModelProvider,
  checkModelProvider,
}: Pick<
  SettingsPageProps,
  | "L"
  | "locale"
  | "modelProvider"
  | "modelProviderCapabilities"
  | "modelProviderCheck"
  | "modelForm"
  | "setModelForm"
  | "runAction"
  | "saveModelProvider"
  | "checkModelProvider"
>) {
  const providerPresetById = getProviderPresetMap(modelProviderCapabilities);
  const backendOptions = getBackendOptions(modelProviderCapabilities);
  const capability = modelProviderCapabilities?.active_provider;
  const currentProviderProduct = PRODUCT_PROVIDER_PRESETS.find((preset) => preset.provider === modelForm.provider) || PRODUCT_PROVIDER_PRESETS[0];

  function applyProviderPreset(preset: ProductProviderPreset) {
    const apiPreset = providerPresetById.get(preset.provider);
    setModelForm((current: ModelForm) => ({
      ...current,
      provider: preset.provider,
      backend: apiPreset?.backend || preset.backend || current.backend || "auto",
      model: preset.defaultModel,
      baseUrl: apiPreset?.default_base_url ?? preset.defaultBaseUrl ?? "",
      apiPath: apiPreset?.default_api_path ?? preset.defaultApiPath ?? "",
      authEnv: apiPreset?.default_auth_env ?? preset.defaultAuthEnv ?? "",
      apiKey: "",
    }));
  }

  return (
    <Panel id="settings-model" title={L("模型供应商", "Model providers")} eyebrow={L("默认模型", "Default model")} span="span-12">
      <div className="settings-shell">
        <div className="provider-card-grid">
          {PRODUCT_PROVIDER_PRESETS.map((preset) => {
            const selected = modelForm.provider === preset.provider;
            const apiPreset = providerPresetById.get(preset.provider);
            return (
              <Button type="text" key={preset.provider} className={`provider-card ${selected ? "selected" : ""}`} onClick={() => applyProviderPreset(preset)}>
                <div>
                  <strong>{preset.label}</strong>
                  <span>{locale === "zh-CN" ? preset.zhDescription : preset.enDescription}</span>
                </div>
                <div className="provider-card-meta">
                  <Badge tone={selected ? "ok" : "neutral"}>{preset.region}</Badge>
                  <small>{providerFamilyLabel(apiPreset?.family || preset.backend, locale)}</small>
                </div>
              </Button>
            );
          })}
        </div>

        <section className="settings-card strong">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{L("当前默认路线", "Current default route")}</p>
              <h3>{currentProviderProduct?.label || modelForm.provider}</h3>
            </div>
            <Badge tone={modelProvider?.configured ? "ok" : "warn"}>{modelProvider?.configured ? L("已保存", "saved") : L("待配置", "not configured")}</Badge>
          </div>
          <Form
            className="settings-antd-form"
            layout="vertical"
            size="large"
            autoComplete="off"
            onFinish={() => runAction(saveModelProvider, L("保存模型供应商失败", "Save model provider failed"))}
          >
            <SettingsFormGrid>
              <Form.Item label={L("模型名", "Model")}>
                <Input value={modelForm.model} onChange={(event) => setModelForm({ ...modelForm, model: event.target.value })} />
              </Form.Item>
              <Form.Item className="span-field" label="API Key">
                <Input.Password
                  autoComplete="new-password"
                  placeholder={L("保存到本地运行时密钥文件，界面不会回显", "Saved to the local runtime secret file; never shown again")}
                  value={modelForm.apiKey}
                  onChange={(event) => setModelForm({ ...modelForm, apiKey: event.target.value })}
                />
              </Form.Item>
            </SettingsFormGrid>
            <AdvancedSection title={L("高级连接参数", "Advanced connection")} className="compact-advanced">
                <SettingsFormGrid>
                  <Form.Item label={L("供应商标识", "Provider ID")}>
                    <Input value={modelForm.provider} onChange={(event) => setModelForm({ ...modelForm, provider: event.target.value })} />
                  </Form.Item>
                  <Form.Item label={L("接入方式", "Backend")}>
                    <Select
                      value={modelForm.backend}
                      onChange={(value) => setModelForm({ ...modelForm, backend: value })}
                      options={backendOptions.map((backend) => ({ value: backend, label: providerFamilyLabel(backend, locale) }))}
                    />
                  </Form.Item>
                  <Form.Item label={L("密钥变量名", "API key environment")}>
                    <Input value={modelForm.authEnv} onChange={(event) => setModelForm({ ...modelForm, authEnv: event.target.value })} />
                  </Form.Item>
                  <Form.Item label={L("服务地址", "Base URL")}>
                    <Input value={modelForm.baseUrl} onChange={(event) => setModelForm({ ...modelForm, baseUrl: event.target.value })} />
                  </Form.Item>
                  <Form.Item label={L("接口路径", "API Path")}>
                    <Input value={modelForm.apiPath} onChange={(event) => setModelForm({ ...modelForm, apiPath: event.target.value })} />
                  </Form.Item>
                </SettingsFormGrid>
            </AdvancedSection>
            <Space className="settings-form-actions" wrap>
              <Button type="primary" htmlType="submit">{L("保存默认模型", "Save default model")}</Button>
              <Button onClick={() => runAction(() => checkModelProvider(false), L("检查模型能力失败", "Check model capability failed"))}>
                {L("检查能力", "Check capability")}
              </Button>
              <Button onClick={() => runAction(() => checkModelProvider(true), L("实时探测模型失败", "Live model probe failed"))}>
                {L("实时探测", "Live probe")}
              </Button>
            </Space>
          </Form>
          {capability ? (
            <div className="capability-strip">
              <span>
                {L("接入方式", "Backend")}：{providerFamilyLabel(capability.resolved_backend, locale)}
              </span>
              <span>LiteLLM：{capability.litellm_model || "-"}</span>
              <Badge tone={capability.supports_tool_calling ? "ok" : "warn"}>Tool calling {capability.supports_tool_calling ? "✓" : "—"}</Badge>
              <Badge tone={capability.supports_json_mode ? "ok" : "neutral"}>JSON {capability.supports_json_mode ? "✓" : "—"}</Badge>
              <Badge tone={capability.supports_streaming ? "ok" : "neutral"}>Streaming {capability.supports_streaming ? "✓" : "—"}</Badge>
            </div>
          ) : null}
          {modelProviderCheck ? <ModelProviderCheckSummary L={L} locale={locale} modelProviderCheck={modelProviderCheck} /> : null}
        </section>
      </div>
    </Panel>
  );
}

export function RoleModelSettings({
  L,
  locale,
  modelProviderCapabilities,
  roleProfiles,
  selectedModelRole,
  setSelectedModelRole,
  selectedRoleProfile,
  roleModelForm,
  setRoleModelForm,
  runAction,
  saveRoleModelProfile,
}: Pick<
  SettingsPageProps,
  | "L"
  | "locale"
  | "modelProviderCapabilities"
  | "roleProfiles"
  | "selectedModelRole"
  | "setSelectedModelRole"
  | "selectedRoleProfile"
  | "roleModelForm"
  | "setRoleModelForm"
  | "runAction"
  | "saveRoleModelProfile"
>) {
  const providerPresetById = getProviderPresetMap(modelProviderCapabilities);
  const backendOptions = getBackendOptions(modelProviderCapabilities);

  function applyRoleProviderPreset(preset: ProductProviderPreset) {
    const apiPreset = providerPresetById.get(preset.provider);
    setRoleModelForm((current: RoleModelForm) => ({
      ...current,
      inheritDefault: false,
      provider: preset.provider,
      backend: apiPreset?.backend || preset.backend || "auto",
      model: preset.defaultModel,
      baseUrl: apiPreset?.default_base_url ?? preset.defaultBaseUrl ?? "",
      apiPath: apiPreset?.default_api_path ?? preset.defaultApiPath ?? "",
      authEnv: apiPreset?.default_auth_env ?? preset.defaultAuthEnv ?? "",
      apiKey: "",
    }));
  }

  return (
    <Panel id="settings-roles" title={L("角色模型", "Role model profiles")} eyebrow={L("多 Agent 路线", "Agent role routes")} span="span-12">
      <div className="role-settings-layout">
        <div className="role-profile-grid">
          {MODEL_AGENT_ROLES.map((role) => {
            const profile = roleProfiles.find((item) => item.role === role);
            const selected = selectedModelRole === role;
            return (
              <Button type="text" className={`role-profile-card ${selected ? "selected" : ""}`} key={role} onClick={() => setSelectedModelRole(role)}>
                <div>
                  <strong>{ROLE_LABELS[role]}</strong>
                  <span>{roleDescription(role, locale)}</span>
                </div>
                <Badge tone={profile?.configured ? "ok" : "warn"}>
                  {profile?.inherit_default ? L("继承默认", "inherits") : profile?.configured ? L("独立路线", "override") : L("待配置", "missing")}
                </Badge>
              </Button>
            );
          })}
        </div>
        <section className="settings-card">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{L("正在编辑", "Editing")}</p>
              <h3>{ROLE_LABELS[selectedModelRole]}</h3>
            </div>
            {selectedRoleProfile ? <Badge tone={roleProfileTone(selectedRoleProfile)}>{routeSelectionLabel(selectedRoleProfile.selected_route, locale)}</Badge> : null}
          </div>
          {selectedRoleProfile ? <RoleProfileSummary L={L} locale={locale} selectedRoleProfile={selectedRoleProfile} /> : null}
          <div className="role-provider-shortcuts">
            {PRODUCT_PROVIDER_PRESETS.slice(0, 8).map((preset) => (
              <Button size="small" key={preset.provider} onClick={() => applyRoleProviderPreset(preset)}>
                {preset.label}
              </Button>
            ))}
          </div>
          <Form
            className="settings-antd-form"
            layout="vertical"
            size="large"
            autoComplete="off"
            onFinish={() => runAction(saveRoleModelProfile, L("保存角色模型失败", "Save role model profile failed"))}
          >
            <SettingsFormGrid>
              <Form.Item label={L("路线策略", "Route strategy")}>
                <Select
                  value={roleModelForm.inheritDefault ? "true" : "false"}
                  onChange={(value) => setRoleModelForm({ ...roleModelForm, inheritDefault: value === "true" })}
                  options={[
                    { value: "true", label: L("继承默认模型，可保留角色预算", "Inherit default model, keep role budgets") },
                    { value: "false", label: L("使用独立角色模型", "Use independent role route") },
                  ]}
                />
              </Form.Item>
              <Form.Item label={L("供应商", "Provider")}>
                <Input
                  placeholder={roleModelForm.inheritDefault ? L("留空继承默认 Provider", "blank = inherit provider") : "deepseek_official"}
                  value={roleModelForm.provider}
                  onChange={(event) => setRoleModelForm({ ...roleModelForm, provider: event.target.value })}
                />
              </Form.Item>
              <Form.Item label={L("模型名", "Model")}>
                <Input
                  placeholder={roleModelForm.inheritDefault ? L("留空继承默认模型", "blank = inherit model") : "model-name"}
                  value={roleModelForm.model}
                  onChange={(event) => setRoleModelForm({ ...roleModelForm, model: event.target.value })}
                />
              </Form.Item>
              <Form.Item label="API Key">
                <Input.Password
                  autoComplete="new-password"
                  placeholder={L("仅写入，不回显", "write-only")}
                  value={roleModelForm.apiKey}
                  onChange={(event) => setRoleModelForm({ ...roleModelForm, apiKey: event.target.value })}
                />
              </Form.Item>
            </SettingsFormGrid>
            <AdvancedSection title={L("高级连接与预算参数", "Advanced routing and budget")} className="compact-advanced">
                <RoleAdvancedFields
                  L={L}
                  locale={locale}
                  backendOptions={backendOptions}
                  roleModelForm={roleModelForm}
                  setRoleModelForm={setRoleModelForm}
                />
            </AdvancedSection>
            <Button className="settings-form-submit" type="primary" htmlType="submit">
              {L("保存角色模型", "Save role model")}
            </Button>
          </Form>
        </section>
      </div>
    </Panel>
  );
}

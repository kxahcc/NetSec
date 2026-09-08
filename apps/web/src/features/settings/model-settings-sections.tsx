import { Alert, Button, Form, Select, Space } from "antd";
import { ApiOutlined, FileSearchOutlined } from "@ant-design/icons";
import { InputNumber } from "antd";

import { Badge, Panel } from "../../components/ui";
import { ModelRouteFields, applyModelProviderPreset, productProviderOptions } from "./model-route-fields";
import { MODEL_AGENT_ROLES, PRODUCT_PROVIDER_PRESETS, providerFamilyLabel, providerRegionLabel, roleDescription, roleLabel, roleProfileTone, routeSelectionLabel, settingsActionLabel } from "./settings-support";
import { ModelProviderCheckSummary, RoleProfileSummary, getBackendOptions, getProviderPresetMap } from "./settings-detail-panels";
import type { SettingsPageProps } from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

export function ModelProviderSettings({
  t,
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
  | "t"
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
  const litellmBackendSelected = (modelProvider?.backend || modelForm.backend) === "litellm";
  const showLiteLLMStatus = Boolean(
    capability
      && (
        litellmBackendSelected
        || capability.resolved_backend === "litellm"
        || (modelProvider?.backend || modelForm.backend) === "auto"
      ),
  );
  const litellmMissing = capability ? !capability.litellm_available : false;
  const litellmBadgeText = !capability
    ? ""
    : capability.litellm_available
      ? t("settings.model.litellmInstalled")
      : litellmBackendSelected
        ? t("settings.model.litellmSelectedUnavailable")
        : t("settings.model.litellmFallback");
  const providerOptions = productProviderOptions();

  return (
    <Panel id="settings-model" title={t("settings.model.panelTitle")} eyebrow={t("settings.model.panelEyebrow")} span="span-12">
      <div className="settings-shell model-settings-shell">
        <section className="settings-card provider-picker-card">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{t("settings.model.provider")}</p>
              <h3>{t("settings.model.chooseDefaultRoute")}</h3>
            </div>
            <Badge tone={currentProviderProduct.region === "CN" ? "ok" : currentProviderProduct.region === "Local" ? "neutral" : "warn"}>
              {providerRegionLabel(currentProviderProduct.region, t)}
            </Badge>
          </div>
          <Select
            className="provider-search-select"
            size="large"
            showSearch
            value={modelForm.provider}
            optionFilterProp="label"
            options={providerOptions}
            onChange={(value) => {
              const preset = PRODUCT_PROVIDER_PRESETS.find((item) => item.provider === value);
              if (preset) setModelForm((current) => applyModelProviderPreset(current, preset, providerPresetById.get(preset.provider)));
            }}
          />
          <div className="provider-selected-summary">
            <strong>{currentProviderProduct.label}</strong>
            <span>{t(currentProviderProduct.descriptionKey)}</span>
            <div className="provider-card-meta">
              <Badge tone="neutral">{providerFamilyLabel(providerPresetById.get(currentProviderProduct.provider)?.family || currentProviderProduct.backend, t)}</Badge>
              <small>{currentProviderProduct.defaultModel}</small>
            </div>
          </div>
          {capability && litellmBackendSelected && capability.resolved_backend !== "litellm" ? (
            <Alert
              type="warning"
              showIcon
              title={t("settings.model.notViaLitellm")}
              description={
                capability.warnings?.[0]
                  ? settingsActionLabel(capability.warnings[0], t)
                  : t("settings.model.litellmFallbackDescription")
              }
            />
          ) : null}
        </section>
        <section className="settings-card strong">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{t("settings.model.defaultRoute")}</p>
              <h3>{currentProviderProduct?.label || modelForm.provider}</h3>
            </div>
            <Badge tone={modelProvider?.configured ? "ok" : "warn"}>{modelProvider?.configured ? t("settings.model.saved") : t("settings.model.notConfigured")}</Badge>
          </div>
          <Form
            className="settings-antd-form"
            layout="vertical"
            size="large"
            autoComplete="off"
            onFinish={() => runAction(saveModelProvider, t("settings.model.saveFailed"))}
          >
            <ModelRouteFields
              t={t}
              locale={locale}
              value={modelForm}
              onChange={setModelForm}
              providerOptions={providerOptions}
              backendOptions={backendOptions}
              providerPresetById={providerPresetById}
            />
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{t("settings.model.globalBudget")}</p>
                <h3>{t("settings.model.globalBudgetHint")}</h3>
              </div>
            </div>
            <SettingsFormGrid>
              <Form.Item label={t("settings.model.uncachedTokenBudget")} extra={t("settings.model.uncachedTokenBudgetHint")}>
                <InputNumber
                  min={0}
                  step={10000}
                  style={{ width: "100%" }}
                  value={modelForm.globalUncachedTokenBudget ? Number(modelForm.globalUncachedTokenBudget) : 0}
                  onChange={(value) => setModelForm({ ...modelForm, globalUncachedTokenBudget: value == null ? "" : String(value) })}
                />
              </Form.Item>
              <Form.Item label={t("settings.model.costBudgetUsd")} extra={t("settings.model.costBudgetUsdHint")}>
                <InputNumber
                  min={0}
                  step={0.5}
                  style={{ width: "100%" }}
                  value={modelForm.globalCostBudgetUsd ? Number(modelForm.globalCostBudgetUsd) : 0}
                  onChange={(value) => setModelForm({ ...modelForm, globalCostBudgetUsd: value == null ? "" : String(value) })}
                />
              </Form.Item>
            </SettingsFormGrid>
            <Space className="settings-form-actions" wrap>
              <Button type="primary" htmlType="submit">{t("settings.model.saveDefault")}</Button>
              <Button icon={<FileSearchOutlined />} onClick={() => runAction(() => checkModelProvider(false), t("settings.model.checkFailed"))}>
                {t("settings.model.checkCapability")}
              </Button>
              <Button icon={<ApiOutlined />} onClick={() => runAction(() => checkModelProvider(true), t("settings.model.liveProbeFailed"))}>
                {t("settings.model.liveProbe")}
              </Button>
            </Space>
          </Form>
          {capability ? (
            <div className="capability-strip">
              <span>{t("settings.model.capabilityHints")}</span>
              <span>
                {t("settings.model.selectedBackend")}: {providerFamilyLabel(modelProvider?.backend || modelForm.backend, t)}
              </span>
              <span>
                {t("settings.model.resolvedBackend")}: {providerFamilyLabel(capability.resolved_backend, t)}
              </span>
              {capability.resolved_backend === "litellm" ? <span>LiteLLM: {capability.litellm_model || "-"}</span> : null}
              {showLiteLLMStatus ? (
                <Badge tone={capability.litellm_available ? "ok" : litellmBackendSelected && litellmMissing ? "danger" : "warn"}>
                  {litellmBadgeText}
                </Badge>
              ) : null}
              <Badge tone={capability.supports_tool_calling ? "ok" : "warn"}>
                {t("settings.model.toolCalling")} {capability.supports_tool_calling ? "✓" : "—"}
              </Badge>
              <Badge tone={capability.supports_json_mode ? "ok" : "neutral"}>{t("settings.model.structuredOutput")} {capability.supports_json_mode ? "✓" : "—"}</Badge>
              <Badge tone={capability.supports_streaming ? "ok" : "neutral"}>{t("settings.model.streaming")} {capability.supports_streaming ? "✓" : "—"}</Badge>
            </div>
          ) : null}
          {capability?.warnings?.length ? (
            <div className="soft-result-card">
              <strong>{t("settings.model.routeNotice")}</strong>
              {capability.warnings.map((warning) => <p key={warning}>{settingsActionLabel(warning, t)}</p>)}
            </div>
          ) : null}
          {modelProviderCheck ? <ModelProviderCheckSummary t={t} modelProviderCheck={modelProviderCheck} /> : null}
        </section>
      </div>
    </Panel>
  );
}

export function RoleModelSettings({
  t,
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
  | "t"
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
  const providerOptions = productProviderOptions();

  return (
    <Panel id="settings-roles" title={t("settings.roles.panelTitle")} eyebrow={t("settings.roles.panelEyebrow")} span="span-12">
      <div className="role-settings-layout">
        <div className="role-profile-grid">
          {MODEL_AGENT_ROLES.map((role) => {
            const profile = roleProfiles.find((item) => item.role === role);
            const selected = selectedModelRole === role;
            return (
              <Button type="text" className={`role-profile-card ${selected ? "selected" : ""}`} key={role} onClick={() => setSelectedModelRole(role)}>
                <div>
                  <strong>{roleLabel(role, t)}</strong>
                  <span>{roleDescription(role, t)}</span>
                </div>
                <Badge tone={profile?.configured ? "ok" : "warn"}>
                  {profile?.inherit_default ? t("settings.roles.inherit") : profile?.configured ? t("settings.roles.override") : t("settings.roles.missing")}
                </Badge>
              </Button>
            );
          })}
        </div>
        <section className="settings-card">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{t("settings.roles.editing")}</p>
              <h3>{roleLabel(selectedModelRole, t)}</h3>
            </div>
            {selectedRoleProfile ? <Badge tone={roleProfileTone(selectedRoleProfile)}>{routeSelectionLabel(selectedRoleProfile.selected_route, t)}</Badge> : null}
          </div>
          {selectedRoleProfile ? <RoleProfileSummary t={t} locale={locale} selectedRoleProfile={selectedRoleProfile} /> : null}
          <Form
            className="settings-antd-form"
            layout="vertical"
            size="large"
            autoComplete="off"
            onFinish={() => runAction(saveRoleModelProfile, t("settings.roles.saveFailed"))}
          >
            <SettingsFormGrid>
              <Form.Item label={t("settings.roles.strategy")}>
                <Select
                  value={roleModelForm.inheritDefault ? "true" : "false"}
                  onChange={(value) => setRoleModelForm({ ...roleModelForm, inheritDefault: value === "true" })}
                  options={[
                    { value: "true", label: t("settings.roles.strategyInherit") },
                    { value: "false", label: t("settings.roles.strategyOverride") },
                  ]}
                />
              </Form.Item>
            </SettingsFormGrid>
            <p className="settings-field-hint">{t("settings.roles.inheritHint")}</p>
            <ModelRouteFields
              t={t}
              locale={locale}
              value={roleModelForm}
              onChange={setRoleModelForm}
              providerOptions={providerOptions}
              backendOptions={backendOptions}
              providerPresetById={providerPresetById}
              routeFieldsDisabled={roleModelForm.inheritDefault}
              apiKeyPlaceholder={t("settings.roles.writeOnly")}
              includeBudgetFields
            />
            <Button className="settings-form-submit" type="primary" htmlType="submit">
              {t("settings.roles.save")}
            </Button>
          </Form>
        </section>
      </div>
    </Panel>
  );
}

import { Alert, Button, Form, Input, Select, Space } from "antd";
import { ApiOutlined, FileSearchOutlined } from "@ant-design/icons";
import { InputNumber } from "antd";
import { useMemo, useState } from "react";

import { Badge, Panel } from "../../components/ui";
import {
  runtimeV3ReasoningEffortLabel,
  runtimeV3TaskTypeLabel,
} from "../../components/runtime-v3-format";
import { providerLabel } from "../../product/model-route";
import { ModelRouteFields, applyProviderSelection, productProviderOptions } from "./model-route-fields";
import { configSourceLabel, providerDescriptionKey, providerFamilyLabel, providerRegionKey, providerRegionLabel, roleDescription, roleLabel, roleProfileTone, routeSelectionLabel, settingsActionLabel } from "./settings-support";
import { ModelProviderCheckSummary, RoleProfileSummary, getBackendOptions, getProviderPresetMap } from "./settings-detail-panels";
import { ConfiguredModelCatalogPanel } from "./ConfiguredModelCatalogPanel";
import type { SettingsPageProps } from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

const DEFAULT_REASONING_EFFORTS = ["none", "minimal", "low", "medium", "high", "xhigh", "max"];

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
  const apiPreset = providerPresetById.get(modelForm.provider);
  const currentProviderLabel = apiPreset?.label || providerLabel(modelForm.provider) || modelForm.provider;
  const effectiveProvider = modelProvider?.provider || modelForm.provider;
  const effectivePreset = providerPresetById.get(effectiveProvider) || apiPreset;
  const effectiveProviderLabel = effectivePreset?.label || providerLabel(effectiveProvider) || effectiveProvider;
  const effectiveProviderRegion = providerRegionKey(effectivePreset);
  const effectiveDescriptionKey = providerDescriptionKey(effectiveProvider);
  const effectiveTranslatedDescription = t(effectiveDescriptionKey);
  const effectiveProviderDescription = effectiveTranslatedDescription !== effectiveDescriptionKey
    ? effectiveTranslatedDescription
    : effectivePreset?.notes || t("settings.model.configHint");
  const configuredRouteLabel = modelProvider?.configured && modelProvider.model
    ? `${providerLabel(modelProvider.provider)} · ${modelProvider.model}`
    : t("settings.model.notConfigured");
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
  const providerOptions = productProviderOptions(modelProviderCapabilities, modelForm.provider);

  return (
    <section id="settings-model" className="model-settings-shell" aria-label={t("settings.model.panelTitle")}>
      <section className="settings-card model-route-overview">
        <div className="model-route-overview-main">
          <span className="model-route-overview-icon" aria-hidden="true">
            <ApiOutlined />
          </span>
          <div className="model-route-overview-copy">
            <p className="eyebrow">{t("settings.model.defaultRoute")}</p>
            <h3>{configuredRouteLabel}</h3>
            <p>{effectiveProviderDescription}</p>
          </div>
        </div>
        <div className="model-route-overview-badges">
          <Badge tone={modelProvider?.configured ? "ok" : "warn"}>
            {modelProvider?.configured ? t("settings.model.saved") : t("settings.model.notConfigured")}
          </Badge>
          <Badge tone={effectiveProviderRegion === "cn" ? "ok" : effectiveProviderRegion === "local" || effectiveProviderRegion === "custom" ? "neutral" : "warn"}>
            {providerRegionLabel(effectiveProviderRegion, t)}
          </Badge>
        </div>
        <details className="model-route-rules">
          <summary>{t("settings.model.effectiveRules")}</summary>
          <div className="settings-contract-strip">
            <span>
              <strong>{t("settings.contract.source")}:</strong>{" "}
              {configSourceLabel(modelProvider?.source, t)}
            </span>
            <span>
              <strong>{t("settings.contract.effectiveValue")}:</strong>{" "}
              {modelProvider
                ? `${providerLabel(modelProvider.provider)} · ${modelProvider.model}`
                : "-"}
            </span>
            <span>
              <strong>{t("settings.contract.readback")}:</strong>{" "}
              {modelProvider?.configured
                ? t("settings.contract.saved")
                : t("settings.contract.notConfigured")}
            </span>
            <span>
              <strong>{t("settings.contract.consumer")}:</strong>{" "}
              {t("settings.contract.modelConsumer")}
            </span>
            <span>
              <strong>{t("settings.contract.applyMode")}:</strong>{" "}
              {t("settings.contract.modelApplyMode")}
            </span>
          </div>
        </details>
      </section>

      <Form
        className="settings-antd-form model-provider-form"
        layout="vertical"
        size="large"
        autoComplete="off"
        onFinish={() => runAction(saveModelProvider, t("settings.model.saveFailed"))}
      >
        <div className="model-settings-grid">
          <section className="settings-card model-config-card">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{t("settings.model.panelEyebrow")}</p>
                <h3>{t("settings.model.configTitle")}</h3>
              </div>
              <Badge tone="neutral">{currentProviderLabel}</Badge>
            </div>
            <ModelRouteFields
              t={t}
              locale={locale}
              value={modelForm}
              onChange={setModelForm}
              providerOptions={providerOptions}
              backendOptions={backendOptions}
              providerPresetById={providerPresetById}
            />
          </section>

          <section className="settings-card model-budget-card">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{t("settings.model.globalBudget")}</p>
                <h3>{t("settings.model.budgetTitle")}</h3>
              </div>
            </div>
            <p className="settings-field-hint model-section-hint">
              {t("settings.model.globalBudgetHint")}
            </p>
            <SettingsFormGrid columns={1}>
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
              <Form.Item label={t("settings.model.toolCallBudget")} extra={t("settings.model.toolCallBudgetHint")}>
                <InputNumber
                  min={0}
                  step={100}
                  style={{ width: "100%" }}
                  value={modelForm.globalToolCallBudget ? Number(modelForm.globalToolCallBudget) : 0}
                  onChange={(value) => setModelForm({ ...modelForm, globalToolCallBudget: value == null ? "" : String(value) })}
                />
              </Form.Item>
            </SettingsFormGrid>
          </section>
        </div>

        {capability || modelProviderCheck ? (
          <section className="settings-card model-diagnostics-card">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{t("settings.model.diagnosticsEyebrow")}</p>
                <h3>{t("settings.model.diagnosticsTitle")}</h3>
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
            {capability ? (
              <div className="capability-strip">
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
                {capability.context_window_tokens ? (
                  <Badge tone="neutral">{t("settings.model.contextWindow")} {compactTokenCount(capability.context_window_tokens)}</Badge>
                ) : null}
                {capability.supports_prompt_cache ? <Badge tone="ok">{t("settings.model.promptCacheSupported")}</Badge> : null}
                {capability.supports_reasoning ? <Badge tone="ok">{t("settings.model.reasoningSupported")}</Badge> : null}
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
        ) : null}

        <div className="model-settings-actions">
          <Space wrap>
            <Button icon={<FileSearchOutlined />} onClick={() => runAction(() => checkModelProvider(false), t("settings.model.checkFailed"))}>
              {t("settings.model.checkCapability")}
            </Button>
            <Button icon={<ApiOutlined />} onClick={() => runAction(() => checkModelProvider(true), t("settings.model.liveProbeFailed"))}>
              {t("settings.model.liveProbe")}
            </Button>
          </Space>
          <Button type="primary" htmlType="submit">
            {t("settings.model.saveDefault")}
          </Button>
        </div>
      </Form>

      <ConfiguredModelCatalogPanel
        signature={`${modelProvider?.provider || ""}:${modelProvider?.model || ""}:${modelProvider?.configured ? "1" : "0"}`}
      />
    </section>
  );
}

export function RoleModelSettings({
  L,
  t,
  locale,
  modelProviderCapabilities,
  roleProfiles,
  runtimeV3ModelRoles,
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
  | "t"
  | "locale"
  | "modelProviderCapabilities"
  | "roleProfiles"
  | "runtimeV3ModelRoles"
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
  const providerOptions = productProviderOptions(modelProviderCapabilities, roleModelForm.provider);
  const [roleQuery, setRoleQuery] = useState("");
  const filteredRoles = useMemo(() => {
    const query = roleQuery.trim().toLowerCase();
    if (!query) return runtimeV3ModelRoles;
    return runtimeV3ModelRoles.filter((item) => [
      item.role,
      roleLabel(item.role, L),
      roleDescription(item.role, L),
      ...item.domains,
      ...item.task_types.map((type) => runtimeV3TaskTypeLabel(L, type)),
    ].join(" ").toLowerCase().includes(query));
  }, [L, roleQuery, runtimeV3ModelRoles]);
  const coreRoles = filteredRoles.filter((item) => item.group === "core");
  const domainRoles = filteredRoles.filter((item) => item.group === "domain");
  const selectedDefinition = runtimeV3ModelRoles.find((item) => item.role === selectedModelRole) || null;
  const reasoningEfforts = modelProviderCapabilities?.reasoning_effort_options?.length
    ? modelProviderCapabilities.reasoning_effort_options
    : DEFAULT_REASONING_EFFORTS;

  return (
    <Panel id="settings-roles" title={t("settings.roles.panelTitle")} eyebrow={t("settings.roles.panelEyebrow")} span="span-12">
      <div className="role-settings-layout">
        <div className="role-profile-groups">
          <Input
            allowClear
            className="role-profile-search"
            value={roleQuery}
            placeholder={L("settings.roles.search")}
            onChange={(event) => setRoleQuery(event.target.value)}
          />
          {[
            { key: "core", title: L("runtimeV3.roles.group.core"), items: coreRoles },
            { key: "domain", title: L("runtimeV3.roles.group.domain"), items: domainRoles },
          ].map((group) => (
            group.items.length ? (
              <div className="role-profile-group" key={group.key}>
                <p className="eyebrow">{group.title}</p>
                <div className="role-profile-grid">
                  {group.items.map((item) => {
                    const role = item.role;
                    const profile = roleProfiles.find((profile) => profile.role === role);
                    const selected = selectedModelRole === role;
                    const taskSummary = item.task_types.length
                      ? item.task_types.map((type) => runtimeV3TaskTypeLabel(L, type)).join(" · ")
                      : "";
                    const description = taskSummary || roleDescription(role, L);
                    return (
                      <Button
                        type="text"
                        className={`role-profile-card ${selected ? "selected" : ""}`}
                        key={role}
                        onClick={() => setSelectedModelRole(role)}
                      >
                        <div>
                          <strong>{roleLabel(role, L)}</strong>
                          <span>{description}</span>
                        </div>
                        <Badge tone={profile?.configured ? "ok" : "warn"}>
                          {profile?.inherit_default ? t("settings.roles.inherit") : profile?.configured ? t("settings.roles.override") : t("settings.roles.missing")}
                        </Badge>
                      </Button>
                    );
                  })}
                </div>
              </div>
            ) : null
          ))}
        </div>
        <section className="settings-card">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{t("settings.roles.editing")}</p>
              <h3>{roleLabel(selectedModelRole, L)}</h3>
            </div>
            {selectedRoleProfile ? <Badge tone={roleProfileTone(selectedRoleProfile)}>{routeSelectionLabel(selectedRoleProfile.selected_route, t)}</Badge> : null}
          </div>
          {selectedDefinition ? (
            <div className="soft-result-card">
              <div className="runtime-v3-tag-row">
                <Badge tone="info">
                  {selectedDefinition.group === "core"
                    ? L("runtimeV3.roles.group.core")
                    : L("runtimeV3.roles.group.domain")}
                </Badge>
                {selectedDefinition.task_types.map((type) => (
                  <Badge tone="neutral" key={type}>{runtimeV3TaskTypeLabel(L, type)}</Badge>
                ))}
                <Badge tone={selectedDefinition.delegation_enabled ? "ok" : "neutral"}>
                  {selectedDefinition.delegation_enabled
                    ? L("runtimeV3.roles.delegationEnabled")
                    : L("runtimeV3.roles.delegationDisabled")}
                </Badge>
              </div>
              <span>{roleDescription(selectedModelRole, L)}</span>
              {selectedDefinition.skills.length ? (
                <small>{L("runtimeV3.roles.skills")}: {selectedDefinition.skills.join(" · ")}</small>
              ) : null}
            </div>
          ) : null}
          {selectedRoleProfile ? <RoleProfileSummary t={t} locale={locale} selectedRoleProfile={selectedRoleProfile} /> : null}
          {selectedRoleProfile ? (
            <div className="settings-contract-strip">
              <span>
                <strong>{t("settings.contract.source")}:</strong>{" "}
                {selectedRoleProfile.inherit_default
                  ? t("settings.roles.inherit")
                  : t("settings.roles.override")}
              </span>
              <span>
                <strong>{t("settings.contract.effectiveValue")}:</strong>{" "}
                {providerLabel(selectedRoleProfile.provider)} ·{" "}
                {selectedRoleProfile.model}
              </span>
              <span>
                <strong>{t("settings.contract.readback")}:</strong>{" "}
                {selectedRoleProfile.configured
                  ? t("settings.contract.saved")
                  : t("settings.contract.notConfigured")}
              </span>
              <span>
                <strong>{t("settings.contract.consumer")}:</strong>{" "}
                {t("settings.contract.roleConsumer")}
              </span>
              <span>
                <strong>{t("settings.contract.applyMode")}:</strong>{" "}
                {t("settings.contract.roleApplyMode")}
              </span>
            </div>
          ) : null}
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
              <Form.Item label={t("settings.roles.reasoningEffort")}>
                <Select
                  allowClear
                  value={roleModelForm.reasoningEffort || undefined}
                  onChange={(reasoningEffort) => setRoleModelForm({ ...roleModelForm, reasoningEffort: String(reasoningEffort || "") })}
                  options={reasoningEfforts.map((effort) => ({ value: effort, label: runtimeV3ReasoningEffortLabel(t, effort) }))}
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

function compactTokenCount(value: number): string {
  if (value >= 1_000_000) return `${Math.round((value / 1_000_000) * 10) / 10}M`;
  if (value >= 1_000) return `${Math.round((value / 1_000) * 10) / 10}K`;
  return String(value);
}

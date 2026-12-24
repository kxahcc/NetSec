import { Alert, Button, Col, Collapse, Form, Input, Row, Select, Space, Tag, Typography } from "antd";
import { useEffect, useMemo } from "react";

import { useI18n } from "../../i18n";
import { runtimeV3EnvironmentKindLabel, runtimeV3EnvironmentProfileLabel, runtimeV3PackLabel, runtimeV3RoleDescription, runtimeV3RoleLabel, runtimeV3TaskTypeLabel } from "../../components/runtime-v3-format";
import type { ProfessionalDraft } from "../../product/handoff";
import type {
  ProductResourceOptions,
  WorkSessionRecord,
} from "../../types/product-v3";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";
import { ProfessionalPackageUpload } from "./ProfessionalPackageUpload";
import { ProfessionalAdapterEnvironmentSync } from "./ProfessionalAdapterEnvironmentSync";
import { ProfessionalExecutionTargetFields } from "./ProfessionalExecutionTargetFields";
import { draftFromFormValues } from "./professional-draft";
import { allowedPackIds, environmentPolicyAllows, presetOptions as buildPresetOptions } from "./professional-support";

const { TextArea } = Input;
const { Text } = Typography;

export type ProfessionalTaskSubmission = {
  title: string;
  objective: string;
  task_type: string;
  preset_id: string;
  agent_role: string;
  agent_profile_id: string;
  target_context: "lab" | "live" | "competition";
  continuity_mode: "single_run" | "sustained";
  verification_mode: "report" | "flag" | "evaluator" | "trace" | "repair";
  environment_profile: string;
  capability_packs: string[];
  adapter_id: string;
  task_package: string;
  max_steps: number;
  target: string;
  resource_scope_targets: string[];
};

function lines(value: string | string[] | undefined): string[] {
  const rows = Array.isArray(value) ? value : String(value || "").split(/\r?\n|,/);
  return rows.map((item) => item.trim()).filter(Boolean);
}

export function ProfessionalTaskForm({
  projectId,
  catalog,
  resourceOptions,
  initialDraft,
  initialSession,
  submitLabel,
  submitting,
  error,
  onDraftChange,
  onSubmit,
}: {
  projectId: string;
  catalog: RuntimeV3CatalogResponse;
  resourceOptions: ProductResourceOptions;
  initialDraft?: ProfessionalDraft | null;
  initialSession?: WorkSessionRecord | null;
  submitLabel?: string;
  submitting?: boolean;
  error?: string;
  onDraftChange?: (draft: ProfessionalDraft) => void;
  onSubmit: (values: ProfessionalTaskSubmission) => void | Promise<void>;
}) {
  const { L } = useI18n();
  const [form] = Form.useForm();
  const taskType = Form.useWatch("task_type", form) || catalog.default_task_type;
  const presetId = Form.useWatch("preset_id", form) || catalog.default_preset_id;
  const deliveryMode = Form.useWatch("verification_mode", form) || catalog.default_delivery_mode;
  const adapterId = Form.useWatch("adapter_id", form) || "";
  const roleProfileId = Form.useWatch("role_profile_id", form) || "";
  const targetContext = Form.useWatch("target_context", form) || catalog.default_target_context;
  const continuity = Form.useWatch("continuity_mode", form) || catalog.default_continuity_mode;
  const environmentProfile = Form.useWatch("environment_profile", form) || "";
  const selectedPacks: string[] = Form.useWatch("capability_packs", form) || [];
  const taskPackageName = Form.useWatch("task_package", form) || "";

  const presetOptions = useMemo(() => buildPresetOptions(L, catalog.presets), [L, catalog.presets]);

  const selectedPreset = catalog.presets.find((item) => item.preset_id === presetId) || null;
  const targetContexts = catalog.target_contexts
    .filter((value) => !selectedPreset?.allowed_target_contexts.length || selectedPreset.allowed_target_contexts.includes(value));
  const continuityModes = catalog.continuity_modes
    .filter((value) => !selectedPreset?.allowed_continuity_modes.length || selectedPreset.allowed_continuity_modes.includes(value));

  const roleOptions = useMemo(() => catalog.roles
    .filter((role) => !role.task_types.length || role.task_types.includes(taskType))
    .map((role) => ({
      value: role.profile_id || role.role,
      label: runtimeV3RoleLabel(L, role.role),
    })), [L, catalog.roles, taskType]);

  const adapterOptions = useMemo(() => catalog.adapters
    .filter((adapter) => adapter.task_type === taskType)
    .map((adapter) => ({
      value: adapter.adapter_id,
      label: `${adapter.adapter_id}@${adapter.version}${adapter.has_evaluator ? ` · ${L("r3.professional.adapterEvaluator")}` : ""}`,
      hasEvaluator: adapter.has_evaluator,
      targetMode: adapter.target_mode || "dynamic",
      targetLifecycle: adapter.target_lifecycle || "persistent",
      target: adapter.target || "",
      environmentId: adapter.environment_id || "",
    })), [L, catalog.adapters, taskType]);

  const selectedAdapter = adapterOptions.find((option) => option.value === adapterId) || null;
  const evaluatorAvailable = adapterOptions.some((option) => option.hasEvaluator);
  const environmentOptions = useMemo(() => catalog.environments
    .filter((item) => environmentPolicyAllows(resourceOptions, item.profile_id)), [catalog.environments, resourceOptions]);
  const allowedPacks = useMemo(
    () => allowedPackIds(catalog, resourceOptions, environmentProfile),
    [catalog, environmentProfile, resourceOptions],
  );
  const packOptions = useMemo(() => catalog.capability_packs
    .filter((pack) => allowedPacks.has(pack.pack_id))
    .map((pack) => ({ value: pack.pack_id, label: `${runtimeV3PackLabel(L, pack.pack_id)} · ${pack.pack_id}` })), [L, allowedPacks, catalog.capability_packs]);

  useEffect(() => {
    const contract = initialSession?.delivery_contract || null;
    const metadata = initialSession?.metadata || {};
    const initialTaskType = contract?.task_type || catalog.default_task_type;
    const initialPreset = contract?.preset_id || catalog.default_preset_id;
    const allowedEnvironments = catalog.environments
      .filter((item) => environmentPolicyAllows(resourceOptions, item.profile_id));
    const preferredEnvironment = catalog.default_environment_profile
      || resourceOptions.default_environment_profile;
    const environment = contract?.environment_profile
      || allowedEnvironments.find((item) => item.profile_id === preferredEnvironment)?.profile_id
      || allowedEnvironments[0]?.profile_id
      || "";
    const allowedPacksForEnvironment = allowedPackIds(catalog, resourceOptions, environment);
    const requestedPacks = contract?.capability_packs?.length
      ? contract.capability_packs
      : (resourceOptions.default_capability_packs.length
        ? resourceOptions.default_capability_packs
        : catalog.default_capability_packs);
    const roleProfile = String(metadata.agent_profile_id || "")
      || catalog.roles.find((role) => role.role === String(metadata.agent_role || "") && (!role.task_types.length || role.task_types.includes(initialTaskType)))?.profile_id
      || undefined;
    form.setFieldsValue({
      title: initialSession?.title || initialDraft?.title || "",
      objective: initialSession?.objective || initialDraft?.objective || "",
      task_type: contract?.task_type || initialDraft?.task_type || initialTaskType,
      preset_id: contract?.preset_id || initialDraft?.preset_id || initialPreset,
      role_profile_id: roleProfile || initialDraft?.role_profile_id || undefined,
      target_context: contract?.target_context || initialDraft?.target_context || catalog.default_target_context,
      continuity_mode: contract?.continuity_mode || initialDraft?.continuity_mode || catalog.default_continuity_mode,
      verification_mode: contract?.verification_mode || initialDraft?.verification_mode || catalog.default_delivery_mode,
      environment_profile: contract?.environment_profile || initialDraft?.environment_profile || environment,
      capability_packs: (contract?.capability_packs?.length ? contract.capability_packs : initialDraft?.capability_packs?.length ? initialDraft.capability_packs : requestedPacks).filter((pack) => allowedPacksForEnvironment.has(pack)),
      adapter_id: contract?.adapter_id || initialDraft?.adapter_id || undefined,
      task_package: contract?.task_package || initialDraft?.task_package || "",
      max_steps: Number(metadata.max_steps || initialDraft?.max_steps || catalog.default_max_steps || 96),
      target: String(metadata.target || initialDraft?.target || ""),
      resource_scope_targets: lines((metadata.resource_scope_targets as string[] | undefined) || initialDraft?.resource_scope_targets).join("\n"),
    });
  }, [catalog, form, initialDraft?.objective, initialSession?.current_version, initialSession?.work_session_id, resourceOptions]);

  useEffect(() => {
    if (roleProfileId && !roleOptions.some((option) => option.value === roleProfileId)) {
      form.setFieldValue("role_profile_id", undefined);
    }
  }, [form, roleOptions, roleProfileId]);

  useEffect(() => {
    if (adapterId && !adapterOptions.some((option) => option.value === adapterId)) {
      form.setFieldValue("adapter_id", undefined);
    }
  }, [adapterId, adapterOptions, form]);

  useEffect(() => {
    if (deliveryMode === "evaluator" && !selectedAdapter?.hasEvaluator) {
      const evaluatorAdapter = adapterOptions.find((option) => option.hasEvaluator);
      if (evaluatorAdapter) form.setFieldValue("adapter_id", evaluatorAdapter.value);
    }
  }, [adapterOptions, deliveryMode, form, selectedAdapter]);

  useEffect(() => {
    if (!selectedPacks.length) return;
    const next = selectedPacks.filter((pack) => allowedPacks.has(pack));
    if (next.length !== selectedPacks.length) form.setFieldValue("capability_packs", next);
  }, [allowedPacks, form, selectedPacks]);

  useEffect(() => {
    if (selectedPreset && targetContext && !targetContexts.includes(targetContext)) {
      form.setFieldValue("target_context", targetContexts[0] || "");
    }
    if (selectedPreset && continuity && !continuityModes.includes(continuity)) {
      form.setFieldValue("continuity_mode", continuityModes[0] || "");
    }
  }, [continuity, continuityModes, form, selectedPreset, targetContext, targetContexts]);

  const selectedRole = catalog.roles.find((role) => (role.profile_id || role.role) === roleProfileId) || null;
  const noEnvironment = environmentOptions.length === 0;
  const evaluatorBlocked = deliveryMode === "evaluator" && !selectedAdapter?.hasEvaluator;

  return (
    <Form
      form={form}
      layout="vertical"
      className="r3-professional-form"
      onValuesChange={(_changed, allValues) => onDraftChange?.(draftFromFormValues(projectId, allValues, catalog))}
      onFinish={() => {
        const values = form.getFieldsValue(true);
        const role = catalog.roles.find((item) => (item.profile_id || item.role) === values.role_profile_id) || null;
        const adapter = adapterOptions.find((item) => item.value === values.adapter_id) || null;
        if (values.verification_mode === "evaluator" && !adapter?.hasEvaluator) {
          form.setFields([{ name: "adapter_id", errors: [L("r3.professional.evaluatorAdapterRequired")] }]);
          return;
        }
        const objective = String(values.objective || "").trim();
        onSubmit({
          title: String(values.title || "").trim() || objective.slice(0, 80),
          objective,
          task_type: String(values.task_type || catalog.default_task_type),
          preset_id: String(values.preset_id || catalog.default_preset_id),
          agent_role: role?.role || "",
          agent_profile_id: role?.profile_id || "",
          target_context: values.target_context || catalog.default_target_context,
          continuity_mode: values.continuity_mode || catalog.default_continuity_mode,
          verification_mode: values.verification_mode || catalog.default_delivery_mode,
          environment_profile: String(values.environment_profile || ""),
          capability_packs: Array.isArray(values.capability_packs) ? values.capability_packs : [],
          adapter_id: String(values.adapter_id || ""),
          task_package: String(values.task_package || "").trim(),
          max_steps: Number(values.max_steps || catalog.default_max_steps || 96),
          target: adapter?.targetLifecycle === "ephemeral" || adapter?.targetMode === "none"
            ? ""
            : adapter?.targetMode === "fixed"
              ? String(adapter.target || "").trim()
              : String(values.target || "").trim(),
          resource_scope_targets: lines(values.resource_scope_targets),
        });
      }}
    >
      <ProfessionalAdapterEnvironmentSync environmentId={selectedAdapter?.environmentId} environments={catalog.environments} />
      {error ? <Alert type="error" showIcon message={error} className="r3-form-alert" /> : null}
      {noEnvironment ? <Alert type="error" showIcon message={L("r3.professional.noEnvironment")} className="r3-form-alert" /> : null}
      <Row gutter={16}>
        <Col xs={24} lg={10}>
          <Form.Item name="title" label={L("r3.professional.fieldTitle")}>
            <Input maxLength={200} placeholder={L("r3.professional.fieldTitle")} />
          </Form.Item>
        </Col>
        <Col xs={24} lg={14}>
          <Form.Item name="task_type" label={L("r3.professional.fieldTaskType")} rules={[{ required: true }]}>
            <Select options={catalog.task_types.map((value) => ({ value, label: runtimeV3TaskTypeLabel(L, value) }))} />
          </Form.Item>
        </Col>
      </Row>
      <Form.Item name="objective" label={L("r3.professional.fieldObjective")} rules={[{ required: true, whitespace: true }]}>
        <TextArea rows={3} maxLength={10000} placeholder={L("r3.professional.fieldObjective")} />
      </Form.Item>
      <Row gutter={16}>
        <Col xs={24} lg={8}>
          <Form.Item name="preset_id" label={L("r3.professional.fieldPreset")} rules={[{ required: true }]}>
            <Select options={presetOptions} />
          </Form.Item>
        </Col>
        <Col xs={24} lg={16}>
          <Form.Item
            name="role_profile_id"
            label={L("r3.professional.fieldRole")}
            extra={selectedRole ? runtimeV3RoleDescription(L, selectedRole.role) : L("r3.professional.autoRole")}
          >
            <Select allowClear showSearch optionFilterProp="label" options={roleOptions} placeholder={L("r3.professional.autoRole")} />
          </Form.Item>
        </Col>
      </Row>
      <Row gutter={16}>
        <Col xs={24} lg={8}>
          <Form.Item name="target_context" label={L("r3.professional.fieldTargetContext")}>
            <Select options={targetContexts.map((value) => ({ value, label: L(`r3.professional.targetContext.${value}`) }))} />
          </Form.Item>
        </Col>
        <Col xs={24} lg={8}>
          <Form.Item name="continuity_mode" label={L("r3.professional.fieldContinuity")}>
            <Select options={continuityModes.map((value) => ({ value, label: L(`r3.professional.continuity.${value}`) }))} />
          </Form.Item>
        </Col>
        <Col xs={24} lg={8}>
          <Form.Item name="verification_mode" label={L("r3.professional.fieldDelivery")} extra={L("r3.professional.deliveryHint")}>
            <Select
              options={catalog.delivery_modes.map((value) => ({
                value,
                label: L(`r3.professional.delivery.${value}`),
                disabled: value === "evaluator" && !evaluatorAvailable,
              }))}
            />
          </Form.Item>
        </Col>
      </Row>
      {evaluatorBlocked ? (
        <Alert
          type="warning"
          showIcon
          message={evaluatorAvailable ? L("r3.professional.evaluatorAdapterRequired") : L("r3.professional.noEvaluationAdapter")}
          description={evaluatorAvailable ? undefined : L("r3.professional.noEvaluationAdapterHint")}
          className="r3-form-alert"
        />
      ) : null}
      <Collapse
        ghost
        items={[{
          key: "advanced",
          forceRender: true,
          label: (
            <span>
              <strong>{L("r3.professional.advancedTitle")}</strong>
              <Text type="secondary"> · {L("r3.professional.advancedHint")}</Text>
            </span>
          ),
          children: (
            <>
              <Row gutter={16}>
                <Col xs={24} lg={12}>
                  <Form.Item name="environment_profile" label={L("r3.professional.fieldEnvironment")} rules={[{ required: true }]}>
                    <Select
                      options={environmentOptions.map((item) => ({
                        value: item.profile_id,
                        label: `${runtimeV3EnvironmentProfileLabel(L, item.profile_id)} · ${runtimeV3EnvironmentKindLabel(L, item.kind)}`,
                      }))}
                    />
                  </Form.Item>
                </Col>
                <Col xs={24} lg={12}>
                  <Form.Item name="capability_packs" label={L("r3.professional.fieldPacks")}>
                    <Select mode="multiple" allowClear maxTagCount="responsive" options={packOptions} />
                  </Form.Item>
                </Col>
              </Row>
              <Row gutter={16}>
                <Col xs={24} lg={12}>
                  <Form.Item name="adapter_id" label={L("r3.professional.fieldAdapter")}>
                    <Select
                      allowClear
                      options={adapterOptions.map(({ value, label }) => ({ value, label }))}
                      placeholder={L("r3.professional.fieldAdapter")}
                      onChange={(value) => {
                        const nextAdapter = adapterOptions.find((option) => option.value === value);
                        if (nextAdapter?.targetMode === "none") {
                          form.setFieldValue("target", "");
                        }
                        if (!value) {
                          if (deliveryMode === "evaluator") form.setFieldValue("verification_mode", catalog.default_delivery_mode);
                          return;
                        }
                        if (nextAdapter?.hasEvaluator) {
                          form.setFieldValue("verification_mode", "evaluator");
                        } else if (deliveryMode === "evaluator") {
                          form.setFieldValue("verification_mode", catalog.default_delivery_mode);
                        }
                      }}
                    />
                  </Form.Item>
                </Col>
                <Col xs={24} lg={12}>
                  <Form.Item name="task_package" label={L("r3.professional.fieldPackage")}>
                    <Input placeholder={L("r3.professional.fieldPackage")} />
                  </Form.Item>
                </Col>
              </Row>
              {catalog.task_package_enabled ? (
                <ProfessionalPackageUpload
                  projectId={projectId}
                  packageName={taskPackageName}
                  onInstalled={(packageName) => form.setFieldValue("task_package", packageName)}
                />
              ) : null}
              <ProfessionalExecutionTargetFields
                adapter={selectedAdapter}
                maxStepsLabel={L("r3.professional.fieldMaxSteps")}
                maxStepsLimit={catalog.max_steps_limit || 10000}
                targetLabel={L("r3.professional.fieldTarget")}
                workspaceOnlyMessage={L("r3.professional.workspaceOnlyAdapter")}
                ephemeralMessage={L("r3.professional.ephemeralAdapter")}
              />
              <Form.Item name="resource_scope_targets" label={L("r3.professional.fieldResourceScope")}>
                <TextArea rows={2} placeholder="aws:account:123456789012" />
              </Form.Item>
              <Space size={6} wrap>
                {selectedPacks.slice(0, 6).map((pack) => <Tag key={pack}>{runtimeV3PackLabel(L, pack)}</Tag>)}
              </Space>
            </>
          ),
        }]}
      />
      <div className="r3-form-actions">
        <Button type="primary" htmlType="submit" loading={submitting} disabled={noEnvironment || evaluatorBlocked} size="large">
          {submitLabel || L("r3.professional.createOrLaunch")}
        </Button>
        <Text type="secondary">{L("r3.professional.deliveryHint")}</Text>
      </div>
    </Form>
  );
}

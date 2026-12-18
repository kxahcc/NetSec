import {
  Alert,
  Button,
  Col,
  Collapse,
  Divider,
  Form,
  Input,
  InputNumber,
  Row,
  Select,
  Tag,
  Typography,
} from "antd";
import { CloudUploadOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "../api";
import { useI18n } from "../i18n";
import type { RuntimeV3CatalogResponse, RuntimeV3PackageInstallResponse } from "../types";
import {
  runtimeV3EnvironmentKindLabel,
  runtimeV3PackLabel,
  runtimeV3RoleDescription,
  runtimeV3RoleLabel,
  runtimeV3TaskTypeLabel,
} from "./runtime-v3-format";

const { Paragraph, Text } = Typography;
const { TextArea } = Input;

interface ComposerValues {
  objective: string;
  task_type: string;
  environment_profile: string;
  capability_packs: string[];
  agent_profile_id?: string;
  adapter_id?: string;
  resource_scope_targets?: string;
  asset_ids?: string;
  task_package?: string;
  max_steps: number;
}

function lines(value?: string): string[] {
  return (value || "")
    .split(/\r?\n|,/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function policyLabel(L: (key: string, params?: Record<string, string | number | boolean>) => string, value: string): string {
  if (!value) return L("runtimeV3.run.notAvailable");
  const key = `runtimeV3.policy.${value}`;
  const label = L(key);
  return label === key ? value.replace(/_/g, " ") : label;
}

export function RuntimeV3RunComposer({
  engagementId,
  onCreated,
  variant = "panel",
  showRoleSelection = false,
  submitLabel,
  initialObjective = "",
}: {
  engagementId: string;
  onCreated?: (runId: string) => void;
  variant?: "panel" | "embedded" | "bare";
  showRoleSelection?: boolean;
  submitLabel?: string;
  initialObjective?: string;
}) {
  const { L } = useI18n();
  const [form] = Form.useForm<ComposerValues>();
  const queryClient = useQueryClient();
  const initialized = useRef(false);
  const [packageFile, setPackageFile] = useState<File | null>(null);
  const catalogQuery = useQuery({
    queryKey: ["runtime-v3-catalog", engagementId],
    queryFn: () => api.runtimeV3Catalog(engagementId) as Promise<RuntimeV3CatalogResponse>,
    enabled: Boolean(engagementId),
  });
  const catalog = catalogQuery.data;
  const taskType = Form.useWatch("task_type", form);
  const environmentProfile = Form.useWatch("environment_profile", form);
  const selectedPacks = Form.useWatch("capability_packs", form) || [];
  const selectedAgentProfileId = Form.useWatch("agent_profile_id", form);
  const rootClassName = variant === "embedded"
    ? "runtime-v3-run-composer runtime-v3-composer-embedded"
    : variant === "bare"
      ? "runtime-v3-run-composer runtime-v3-composer-bare"
      : "panel span-12 runtime-v3-run-composer";

  useEffect(() => {
    initialized.current = false;
    form.resetFields();
  }, [engagementId, form]);

  useEffect(() => {
    if (!catalog || initialized.current) return;
    initialized.current = true;
    form.setFieldsValue({
      objective: initialObjective.trim() || undefined,
      task_type: catalog.default_task_type,
      environment_profile: catalog.default_environment_profile || catalog.environments[0]?.profile_id || "",
      capability_packs: catalog.default_capability_packs,
      agent_profile_id: undefined,
      max_steps: catalog.default_max_steps,
    });
  }, [catalog, form, initialObjective]);

  const environment = useMemo(
    () => catalog?.environments.find((item) => item.profile_id === environmentProfile),
    [catalog, environmentProfile],
  );
  const packOptions = useMemo(() => {
    if (!catalog) return [];
    const allowed = new Set(environment?.allowed_packs || []);
    return catalog.capability_packs
      .filter((pack) => !allowed.size || allowed.has(pack.pack_id))
      .map((pack) => ({
        value: pack.pack_id,
        label: `${runtimeV3PackLabel(L, pack.pack_id)} · ${pack.pack_id}`,
      }));
  }, [catalog, environment, L]);
  const adapterOptions = useMemo(
    () => (catalog?.adapters || [])
      .filter((adapter) => adapter.task_type === taskType)
      .map((adapter) => ({
        value: adapter.adapter_id,
        label: `${adapter.adapter_id}@${adapter.version}${adapter.has_evaluator ? ` · ${L("runtimeV3.composer.evaluatorAttached")}` : ""}`,
      })),
    [catalog, taskType, L],
  );
  const roleOptions = useMemo(() => {
    if (!catalog) return [];
    return catalog.roles
      .filter((role) => role.task_types.includes(taskType || ""))
      .map((role) => ({
        value: role.profile_id || role.role,
        label: `${runtimeV3RoleLabel(L, role.role)} · ${role.task_types.map((type) => runtimeV3TaskTypeLabel(L, type)).join(" / ")}`,
      }));
  }, [catalog, taskType, L]);
  const selectedRole = useMemo(
    () => (catalog?.roles || []).find((role) => (role.profile_id || role.role) === selectedAgentProfileId) || null,
    [catalog, selectedAgentProfileId],
  );
  useEffect(() => {
    if (!environment?.allowed_packs?.length) return;
    const allowed = new Set(environment.allowed_packs);
    const selected = form.getFieldValue("capability_packs") || [];
    const filtered = selected.filter((value: string) => allowed.has(value));
    if (filtered.length !== selected.length) {
      form.setFieldsValue({ capability_packs: filtered });
    }
  }, [environment, form]);
  useEffect(() => {
    const selected = form.getFieldValue("adapter_id");
    if (!selected) return;
    if (!adapterOptions.some((option) => option.value === selected)) {
      form.setFieldsValue({ adapter_id: undefined });
    }
  }, [adapterOptions, form]);
  useEffect(() => {
    const selected = form.getFieldValue("agent_profile_id");
    if (!selected) return;
    if (!roleOptions.some((option) => option.value === selected)) {
      form.setFieldsValue({ agent_profile_id: undefined });
    }
  }, [roleOptions, form]);

  const packageUpload = useMutation({
    mutationFn: async () => {
      const packageName = String(form.getFieldValue("task_package") || "").trim();
      if (!packageName) throw new Error(L("runtimeV3.composer.packageNameRequired"));
      if (!packageFile) throw new Error(L("runtimeV3.composer.packageFileRequired"));
      const body = new FormData();
      body.append("package_name", packageName);
      body.append("file", packageFile);
      return api.uploadRuntimeV3TaskPackage(engagementId, body) as Promise<RuntimeV3PackageInstallResponse>;
    },
    onSuccess: (installed) => {
      form.setFieldValue("task_package", installed.package_name);
      setPackageFile(null);
    },
  });
  const create = useMutation({
    mutationFn: async (values: ComposerValues) => {
      const objective = values.objective.trim();
      const capabilityPacks = values.capability_packs?.length
        ? values.capability_packs
        : catalog?.default_capability_packs || [];
      const chosenRole = values.agent_profile_id
        ? catalog?.roles.find((role) => (role.profile_id || role.role) === values.agent_profile_id) || null
        : null;
      return api.startRuntimeV3EngagementRun(engagementId, {
        objective,
        task_type: values.task_type,
        title: objective.slice(0, 120),
        actor_id: "operator",
        environment_profile: values.environment_profile,
        capability_packs: capabilityPacks,
        agent_profile_id: chosenRole?.profile_id || "",
        agent_role: chosenRole?.role || "",
        adapter_id: values.adapter_id || "",
        resource_scope_targets: lines(values.resource_scope_targets),
        asset_ids: lines(values.asset_ids),
        task_package: (values.task_package || "").trim(),
        max_steps: Number(values.max_steps || catalog?.default_max_steps || 96),
      }) as Promise<{ run_id: string; task_id: string }>;
    },
    onSuccess: async (launched) => {
      form.resetFields();
      packageUpload.reset();
      setPackageFile(null);
      if (catalog) {
        form.setFieldsValue({
          task_type: catalog.default_task_type,
          environment_profile:
            catalog.default_environment_profile ||
            catalog.environments[0]?.profile_id ||
            "",
          capability_packs: catalog.default_capability_packs,
          agent_profile_id: undefined,
          max_steps: catalog.default_max_steps,
        });
      }
      await queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] });
      onCreated?.(launched.run_id);
    },
  });

  if (catalogQuery.isLoading) {
    return (
      <section className={rootClassName}>
        <div className="runtime-v3-composer-loading">
          <span className="loading-dot" />
          <Text type="secondary">{L("runtimeV3.composer.catalogLoading")}</Text>
        </div>
      </section>
    );
  }
  if (catalogQuery.isError || !catalog) {
    return (
      <section className={rootClassName}>
        <Alert
          type="warning"
          showIcon
          message={L("runtimeV3.composer.catalogUnavailable")}
          description={L("runtimeV3.composer.catalogUnavailableHint")}
        />
      </section>
    );
  }

  const capabilities = environment
    ? [
        { key: "shell", label: L("runtimeV3.composer.shell"), enabled: environment.supports_shell },
        { key: "browser", label: L("runtimeV3.composer.browser"), enabled: environment.supports_browser },
        { key: "binary", label: L("runtimeV3.composer.binary"), enabled: environment.supports_binary_execution },
        { key: "long", label: L("runtimeV3.composer.longRunning"), enabled: environment.supports_long_running_process },
        { key: "persistent", label: L("runtimeV3.composer.persistent"), enabled: environment.supports_persistent_workspace },
      ]
    : [];
  const selectedPackCount = selectedPacks.length || catalog.default_capability_packs.length;

  return (
    <section className={rootClassName}>
      {variant === "embedded" ? (
        <div className="runtime-v3-embedded-composer-head">
          <div>
            <p className="eyebrow">{L("runtimeV3.composer.eyebrow")}</p>
            <h3>{L("runtimeV3.composer.compactTitle")}</h3>
          </div>
          <Text type="secondary">{L("runtimeV3.composer.quickHint")}</Text>
        </div>
      ) : variant === "panel" ? (
        <div className="panel-head runtime-v3-composer-head">
          <div>
            <p className="eyebrow">{L("runtimeV3.composer.eyebrow")}</p>
            <h2>{L("runtimeV3.composer.title")}</h2>
          </div>
        </div>
      ) : null}
      {variant === "panel" ? (
        <Paragraph type="secondary" className="runtime-v3-section-description">
          {L("runtimeV3.composer.description")}
        </Paragraph>
      ) : null}

      <Form<ComposerValues>
        form={form}
        layout="vertical"
        className="runtime-v3-composer-form"
        onFinish={(values) => create.mutate(values)}
      >
        <div className="runtime-v3-form-section runtime-v3-form-intent">
          <div className="runtime-v3-form-section-head">
            <span>01</span>
            <div>
              <h3>{L("runtimeV3.composer.sectionIntent")}</h3>
              <p>{L("runtimeV3.composer.objectiveHint")}</p>
            </div>
          </div>
          <Form.Item
            name="objective"
            label={L("runtimeV3.composer.objective")}
            rules={[{ required: true, message: L("runtimeV3.composer.objectiveRequired") }]}
          >
            <TextArea
              autoSize={{ minRows: variant === "embedded" ? 2 : 3, maxRows: 7 }}
              maxLength={10000}
              placeholder={L("runtimeV3.composer.objectivePlaceholder")}
            />
          </Form.Item>
        </div>

        <div className="runtime-v3-form-section runtime-v3-form-basics">
          <div className="runtime-v3-form-section-head">
            <span>02</span>
            <div>
              <h3>{L("runtimeV3.composer.sectionEnvironment")}</h3>
              <p>{L("runtimeV3.composer.startHint")}</p>
            </div>
          </div>
          <Row gutter={[16, 0]}>
            <Col xs={24} lg={8}>
              <Form.Item name="task_type" label={L("runtimeV3.composer.taskType")} rules={[{ required: true }]}>
                <Select
                  options={catalog.task_types.map((value) => ({
                    value,
                    label: runtimeV3TaskTypeLabel(L, value),
                  }))}
                />
              </Form.Item>
            </Col>
            <Col xs={24} lg={16}>
              <Form.Item name="environment_profile" label={L("runtimeV3.composer.environment")}>
                <Select
                  options={catalog.environments.map((item) => ({
                    value: item.profile_id,
                    label: `${runtimeV3EnvironmentKindLabel(L, item.kind)} · ${item.profile_id}`,
                  }))}
                />
              </Form.Item>
            </Col>
          </Row>
          {showRoleSelection && roleOptions.length ? (
            <Form.Item
              name="agent_profile_id"
              label={L("runtimeV3.composer.agentRole")}
              extra={
                selectedRole
                  ? runtimeV3RoleDescription(L, selectedRole.role) || L("runtimeV3.composer.agentRoleAutoHint")
                  : L("runtimeV3.composer.agentRoleAutoHint")
              }
            >
              <Select
                allowClear
                showSearch
                optionFilterProp="label"
                options={roleOptions}
                placeholder={L("runtimeV3.composer.agentRolePlaceholder")}
              />
            </Form.Item>
          ) : showRoleSelection ? (
            <Text type="secondary" className="runtime-v3-pack-count">
              {L("runtimeV3.composer.agentRoleGeneralHint")}
            </Text>
          ) : null}
          <Text type="secondary" className="runtime-v3-pack-count">
            {L("runtimeV3.composer.defaultPackSummary", { count: selectedPackCount })}
          </Text>
        </div>

        <Collapse
          ghost
          className="runtime-v3-composer-advanced"
          items={[
            {
              key: "advanced",
              label: (
                <div className="runtime-v3-composer-advanced-label">
                  <strong>{L("runtimeV3.composer.advanced")}</strong>
                  <Text type="secondary">{L("runtimeV3.composer.advancedHint")}</Text>
                </div>
              ),
              children: (
                <div className="runtime-v3-form-section runtime-v3-form-advanced">
                  <Form.Item
                    name="capability_packs"
                    label={L("runtimeV3.composer.packs")}
                    extra={L("runtimeV3.composer.packsExtra")}
                  >
                    <Select
                      mode="multiple"
                      allowClear
                      options={packOptions}
                      optionFilterProp="label"
                      placeholder={L("runtimeV3.composer.packsPlaceholder")}
                      maxTagCount="responsive"
                    />
                  </Form.Item>
                  <Text type="secondary" className="runtime-v3-pack-count">
                    {L("runtimeV3.composer.packCount", { count: selectedPackCount })}
                  </Text>
                  {environment ? (
                    <div className="runtime-v3-environment-summary">
                      <div className="runtime-v3-environment-summary-head">
                        <Text strong>{L("runtimeV3.composer.environmentCapabilities")}</Text>
                        <Text type="secondary">
                          {L("runtimeV3.composer.environmentPolicy", {
                            network: policyLabel(L, environment.network_policy || ""),
                            filesystem: policyLabel(L, environment.filesystem_policy || ""),
                            count: environment.allowed_packs.length,
                          })}
                        </Text>
                      </div>
                      <div className="runtime-v3-capability-tags">
                        {capabilities.map((item) => (
                          <Tag key={item.key} color={item.enabled ? "green" : "default"}>
                            {item.label}
                          </Tag>
                        ))}
                      </div>
                    </div>
                  ) : null}
                  <Row gutter={[16, 0]}>
                    <Col xs={24} lg={12}>
                      <Form.Item name="max_steps" label={L("runtimeV3.composer.maxSteps")}>
                        <InputNumber min={1} max={catalog.max_steps_limit} style={{ width: "100%" }} />
                      </Form.Item>
                    </Col>
                    {adapterOptions.length ? (
                      <Col xs={24} lg={12}>
                        <Form.Item
                          name="adapter_id"
                          label={L("runtimeV3.composer.adapter")}
                          extra={L("runtimeV3.composer.adapterExtra")}
                        >
                          <Select
                            allowClear
                            options={adapterOptions}
                            optionFilterProp="label"
                            placeholder={L("runtimeV3.composer.adapterPlaceholder")}
                          />
                        </Form.Item>
                      </Col>
                    ) : null}
                  </Row>
                  <Row gutter={[16, 0]}>
                    <Col xs={24} lg={12}>
                      <Form.Item name="resource_scope_targets" label={L("runtimeV3.composer.resourceScope")}>
                        <TextArea rows={3} placeholder={L("runtimeV3.composer.resourceScopePlaceholder")} />
                      </Form.Item>
                    </Col>
                    <Col xs={24} lg={12}>
                      <Form.Item name="asset_ids" label={L("runtimeV3.composer.assets")}>
                        <TextArea rows={3} placeholder={L("runtimeV3.composer.assetsPlaceholder")} />
                      </Form.Item>
                    </Col>
                  </Row>
                  {catalog.task_package_enabled ? (
                    <div className="runtime-v3-composer-package">
                      <div className="runtime-v3-form-section-head">
                        <span>03</span>
                        <div>
                          <h3>{L("runtimeV3.composer.sectionPackage")}</h3>
                          <p>{L("runtimeV3.composer.adapterExtra")}</p>
                        </div>
                      </div>
                      <Row gutter={[16, 0]} align="bottom">
                        <Col xs={24} lg={10}>
                          <Form.Item name="task_package" label={L("runtimeV3.composer.taskPackage")}>
                            <Input placeholder={L("runtimeV3.composer.taskPackagePlaceholder")} />
                          </Form.Item>
                        </Col>
                        <Col xs={24} lg={14}>
                          <div className="runtime-v3-package-upload">
                            <label className="runtime-v3-file-picker">
                              <CloudUploadOutlined />
                              <span>{packageFile ? packageFile.name : L("runtimeV3.composer.noArchive")}</span>
                              <input
                                key={packageFile ? packageFile.name : "no-package-file"}
                                type="file"
                                accept=".zip,.tar,.tar.gz,.tgz,application/zip,application/gzip,application/x-tar"
                                onChange={(event) => setPackageFile(event.target.files?.[0] || null)}
                              />
                            </label>
                            <Button
                              loading={packageUpload.isPending}
                              disabled={!packageFile}
                              onClick={() => packageUpload.mutate()}
                            >
                              {L("runtimeV3.composer.uploadPackage")}
                            </Button>
                          </div>
                        </Col>
                      </Row>
                      {packageUpload.isError ? (
                        <Alert
                          type="error"
                          showIcon
                          message={L("runtimeV3.composer.packageUploadFailed")}
                          description={(packageUpload.error as Error).message}
                        />
                      ) : null}
                      {packageUpload.data ? (
                        <Alert
                          type="success"
                          showIcon
                          message={L("runtimeV3.composer.packageInstalled", { name: packageUpload.data.package_name })}
                          description={L("runtimeV3.composer.packageSummary", {
                            files: packageUpload.data.file_count,
                            hash: packageUpload.data.sha256.slice(0, 16),
                          })}
                        />
                      ) : null}
                    </div>
                  ) : null}
                </div>
              ),
            },
          ]}
        />

        {create.isError ? (
          <Alert
            type="error"
            showIcon
            message={L("runtimeV3.composer.createFailed")}
            description={(create.error as Error).message}
          />
        ) : null}
        <Divider className="runtime-v3-composer-divider" />
        <div className="runtime-v3-composer-footer">
          <Button
            type="primary"
            size="large"
            htmlType="submit"
            loading={create.isPending}
            icon={<PlayCircleOutlined />}
          >
            {submitLabel || L("runtimeV3.composer.start")}
          </Button>
          <Text type="secondary">{L("runtimeV3.composer.startHint")}</Text>
        </div>
      </Form>
    </section>
  );
}

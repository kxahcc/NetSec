import { Alert, Button, Card, Form, Input, InputNumber, Select, Space, Typography } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "../api";
import type { RuntimeV3CatalogResponse, RuntimeV3PackageInstallResponse } from "../types";

const { Text } = Typography;
const { TextArea } = Input;

interface ComposerValues {
  objective: string;
  task_type: string;
  environment_profile: string;
  capability_packs: string[];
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

export function RuntimeV3RunComposer({
  engagementId,
  onCreated,
}: {
  engagementId: string;
  onCreated?: (runId: string) => void;
}) {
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

  useEffect(() => {
    if (!catalog || initialized.current) return;
    initialized.current = true;
    form.setFieldsValue({
      task_type: catalog.default_task_type,
      environment_profile: catalog.default_environment_profile || catalog.environments[0]?.profile_id || "",
      capability_packs: catalog.default_capability_packs,
      max_steps: catalog.default_max_steps,
    });
  }, [catalog, form]);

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
        label: `${pack.pack_id} — ${pack.description}`,
      }));
  }, [catalog, environment]);
  const adapterOptions = useMemo(
    () => (catalog?.adapters || [])
      .filter((adapter) => adapter.task_type === taskType)
      .map((adapter) => ({
        value: adapter.adapter_id,
        label: `${adapter.adapter_id}@${adapter.version}${adapter.has_evaluator ? " (evaluator)" : ""}`,
      })),
    [catalog, taskType],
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
  const packageUpload = useMutation({
    mutationFn: async () => {
      const packageName = String(form.getFieldValue("task_package") || "").trim();
      if (!packageName) throw new Error("Enter a task package id before uploading.");
      if (!packageFile) throw new Error("Choose a task package archive before uploading.");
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
      const launched = await api.startRuntimeV3EngagementRun(engagementId, {
        objective,
        task_type: values.task_type,
        title: objective.slice(0, 120),
        actor_id: "operator",
        environment_profile: values.environment_profile,
        capability_packs: values.capability_packs || [],
        adapter_id: values.adapter_id || "",
        resource_scope_targets: lines(values.resource_scope_targets),
        asset_ids: lines(values.asset_ids),
        task_package: (values.task_package || "").trim(),
        max_steps: Number(values.max_steps || 96),
      }) as { run_id: string; task_id: string };
      return launched;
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
          max_steps: catalog.default_max_steps,
        });
      }
      await queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] });
      onCreated?.(launched.run_id);
    },
  });

  if (catalogQuery.isLoading) return <Card size="small" loading title="New Runtime V3 Run" />;
  if (catalogQuery.isError || !catalog) {
    return (
      <Card size="small" title="New Runtime V3 Run">
        <Alert type="warning" showIcon message="Runtime V3 catalog is unavailable." />
      </Card>
    );
  }
  return (
    <Card size="small" title="New Runtime V3 Run" className="span-12">
      <Form<ComposerValues>
        form={form}
        layout="vertical"
        onFinish={(values) => create.mutate(values)}
      >
        <Form.Item name="objective" label="Objective" rules={[{ required: true, message: "Objective is required." }]}>
          <TextArea rows={3} maxLength={10000} placeholder="Describe the authorized security task and desired outcome." />
        </Form.Item>
        <Space wrap align="start" style={{ width: "100%" }}>
          <Form.Item name="task_type" label="Task type" rules={[{ required: true }]} style={{ minWidth: 210 }}>
            <Select options={catalog.task_types.map((value) => ({ value, label: value }))} />
          </Form.Item>
          <Form.Item name="environment_profile" label="Execution environment" style={{ minWidth: 260 }}>
            <Select options={catalog.environments.map((item) => ({ value: item.profile_id, label: `${item.profile_id} (${item.kind})` }))} />
          </Form.Item>
          <Form.Item name="max_steps" label="Max steps" style={{ width: 140 }}>
            <InputNumber min={1} max={catalog.max_steps_limit} style={{ width: "100%" }} />
          </Form.Item>
        </Space>
        <Form.Item name="capability_packs" label="Capability packs" extra="Leave empty to use the server default for the selected task type.">
          <Select mode="multiple" allowClear options={packOptions} optionFilterProp="label" />
        </Form.Item>
        {adapterOptions.length ? (
          <Form.Item name="adapter_id" label="Registered adapter (optional unless the task requires an external evaluator)">
            <Select allowClear options={adapterOptions} optionFilterProp="label" />
          </Form.Item>
        ) : null}
        <Space direction="vertical" size={4} style={{ width: "100%" }}>
          <Form.Item name="resource_scope_targets" label="Resource scope prefixes (optional)">
            <TextArea rows={2} placeholder="One prefix per line, for example aws:account:123456789012" />
          </Form.Item>
          <Form.Item name="asset_ids" label="Approved asset IDs (optional)">
            <TextArea rows={2} placeholder="One approved asset id per line; leave empty to use the engagement scope." />
          </Form.Item>
          {catalog.task_package_enabled ? (
            <>
              <Form.Item name="task_package" label="Task package (optional)">
                <Input placeholder="Package id under the controlled runtime package root" />
              </Form.Item>
              <Space wrap align="center">
                <input
                  key={packageFile ? packageFile.name : "no-package-file"}
                  type="file"
                  accept=".zip,.tar,.tar.gz,.tgz,application/zip,application/gzip,application/x-tar"
                  onChange={(event) => setPackageFile(event.target.files?.[0] || null)}
                />
                <Button
                  loading={packageUpload.isPending}
                  disabled={!packageFile}
                  onClick={() => packageUpload.mutate()}
                >
                  Upload task package
                </Button>
                <Text type="secondary">
                  {packageFile ? packageFile.name : "No archive selected"}
                </Text>
              </Space>
              {packageUpload.isError ? (
                <Alert type="error" showIcon message={(packageUpload.error as Error).message} />
              ) : null}
              {packageUpload.data ? (
                <Alert
                  type="success"
                  showIcon
                  message={`Installed ${packageUpload.data.package_name}`}
                  description={`${packageUpload.data.file_count} files · sha256 ${packageUpload.data.sha256.slice(0, 16)}…`}
                />
              ) : null}
            </>
          ) : null}
        </Space>
        {create.isError ? <Alert type="error" showIcon message={(create.error as Error).message} /> : null}
        <Space style={{ marginTop: 12 }}>
          <Button type="primary" htmlType="submit" loading={create.isPending}>Start Runtime V3 Run</Button>
          <Text type="secondary">The server validates scope, environment and adapter authority.</Text>
        </Space>
      </Form>
    </Card>
  );
}

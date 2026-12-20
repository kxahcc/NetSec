import { Alert, Button, Drawer, Form, Select, Space, Tag, Typography } from "antd";
import { useEffect, useMemo } from "react";

import { useI18n } from "../../i18n";
import { projectResourceLabel } from "../../product/resource-labels";
import type {
  ProductResourceOptions,
  ProductResourcePolicy,
  ProductResourceSelection,
  ProductResourceSelectionMode,
} from "../../types/product-v3";

const { Text } = Typography;

const CATEGORIES = [
  "capability_packs",
  "environment_profiles",
  "skills",
  "mcp_connectors",
  "knowledge_collections",
] as const;

type Category = (typeof CATEGORIES)[number];
type PolicyValues = Record<Category, { mode: ProductResourceSelectionMode; ids: string[] }>;

function selectionToValue(selection: ProductResourceSelection) {
  return { mode: selection.mode, ids: [...selection.ids] };
}

export function ProjectResourcePolicyDrawer({
  open,
  projectId,
  options,
  submitting,
  error,
  onClose,
  onSubmit,
}: {
  open: boolean;
  projectId: string;
  options?: ProductResourceOptions | null;
  submitting?: boolean;
  error?: string;
  onClose: () => void;
  onSubmit: (policy: ProductResourcePolicy) => void | Promise<void>;
}) {
  const { L } = useI18n();
  const [form] = Form.useForm<PolicyValues>();
  const values = Form.useWatch([], form) as PolicyValues | undefined;

  useEffect(() => {
    if (!open || !options) return;
    form.setFieldsValue(
      Object.fromEntries(
        CATEGORIES.map((category) => [category, selectionToValue(options.policy[category])]),
      ) as PolicyValues,
    );
  }, [form, open, options]);

  const labels = useMemo(
    () => Object.fromEntries(CATEGORIES.map((category) => [category, L(`r3.projects.resource.category.${category}`)])),
    [L],
  ) as Record<Category, string>;

  return (
    <Drawer
      open={open}
      width={640}
      title={L("r3.projects.resourceDrawerTitle")}
      onClose={onClose}
      extra={(
        <Space>
          <Button onClick={onClose}>{L("r3.common.cancel")}</Button>
          <Button type="primary" loading={submitting} onClick={() => form.submit()}>
            {L("r3.projects.saveResources")}
          </Button>
        </Space>
      )}
    >
      <Alert
        type="info"
        showIcon
        message={L("r3.projects.resourceHint")}
        className="r3-form-alert"
      />
      {error ? <Alert type="error" showIcon message={error} className="r3-form-alert" /> : null}
      {!options ? (
        <Text type="secondary">{L("r3.common.loading")}</Text>
      ) : (
        <Form
          form={form}
          layout="vertical"
          onFinish={(formValues) => {
            const policy = {
              schema_version: options.policy.schema_version,
              ...Object.fromEntries(
                CATEGORIES.map((category) => {
                  const selection = formValues[category] || { mode: "none", ids: [] };
                  return [
                    category,
                    {
                      mode: selection.mode,
                      ids: selection.mode === "allowlist" ? selection.ids || [] : [],
                    },
                  ];
                }),
              ),
            } as ProductResourcePolicy;
            onSubmit(policy);
          }}
        >
          {CATEGORIES.map((category) => {
            const available = options.options[category] || [];
            const current = values?.[category] || { mode: "none", ids: [] };
            const external = ["skills", "mcp_connectors", "knowledge_collections"].includes(category);
            const modeOptions = [
              { value: "none", label: L("r3.projects.resourceNone") },
              { value: "allowlist", label: L("r3.projects.resourceAllowlist") },
              ...(external ? [] : [{ value: "all_installed", label: L("r3.projects.resourceAllInstalled") }]),
            ];
            return (
              <div className="r3-policy-category" key={category}>
                <div className="r3-policy-category-head">
                  <strong>{labels[category]}</strong>
                  <Tag>{L("r3.projects.availableResources", { count: available.length })}</Tag>
                </div>
                <Form.Item name={[category, "mode"]} label={L("r3.projects.resourceMode")}>
                  <Select options={modeOptions} aria-label={`${labels[category]} ${L("r3.projects.resourceMode")}`} />
                </Form.Item>
                {current.mode === "allowlist" ? (
                  <Form.Item
                    name={[category, "ids"]}
                    label={L("r3.projects.effectiveResources")}
                    rules={[{ required: true, message: L("r3.projects.noResources") }]}
                  >
                    <Select
                      mode="multiple"
                      allowClear
                      maxTagCount="responsive"
                      options={available.map((id) => ({
                        value: id,
                        label: projectResourceLabel(L, category, id),
                        title: id,
                      }))}
                      placeholder={available.length ? L("r3.projects.effectiveResources") : L("r3.projects.noResources")}
                      notFoundContent={L("r3.projects.noResources")}
                    />
                  </Form.Item>
                ) : null}
                {current.mode === "all_installed" ? (
                  <Text type="secondary">
                    {available.map((id) => projectResourceLabel(L, category, id)).join(" · ")
                      || L("r3.projects.noResources")}
                  </Text>
                ) : null}
              </div>
            );
          })}
        </Form>
      )}
      {projectId ? <Text type="secondary" className="r3-meta">{projectId}</Text> : null}
    </Drawer>
  );
}

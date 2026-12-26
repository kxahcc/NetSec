import { Button, Col, Drawer, Form, Input, Row, Select, Space, Switch } from "antd";
import type { FormInstance } from "antd";

import { useI18n } from "../../i18n";
import type { OperatorEnvironmentKind } from "../../types";
import { OperatorEnvironmentRemoteSshFields } from "./OperatorEnvironmentRemoteSshFields";

const KINDS: OperatorEnvironmentKind[] = [
  "hybrid",
  "local_vm",
  "container",
  "platform_sandbox",
  "remote_mcp",
];
const PROVIDERS = [
  "internal_service",
  "native_process",
  "container_process",
  "python_runtime",
  "quickjs_runtime",
  "platform_api",
  "remote_mcp",
];
const CAPABILITY_KEYS = [
  "shell",
  "binary_execution",
  "browser",
  "long_running_process",
  "persistent_workspace",
] as const;

export type EnvironmentFormValues = {
  profile_id: string;
  title: string;
  description: string;
  kind: OperatorEnvironmentKind;
  environment_id: string;
  network_policy: string;
  filesystem_policy: string;
  supports_shell: boolean;
  supports_browser: boolean;
  supports_binary_execution: boolean;
  supports_long_running_process: boolean;
  supports_persistent_workspace: boolean;
  allowed_packs: string[];
  available_providers: string[];
  approval_policy: "auto" | "manual";
  remote_enabled: boolean;
  remote_host: string;
  remote_user: string;
  remote_port: number;
  remote_known_hosts: string;
  remote_identity: string;
  remote_certificate: string;
  remote_proxy_jump: string;
  remote_identities_only: boolean;
  remote_workspace: string;
  remote_capability_worker: boolean;
  remote_browser_worker: boolean;
  remote_browser_executable: string;
  remote_python_binary: string;
};

function capabilityLabelKey(key: typeof CAPABILITY_KEYS[number]): string {
  if (key === "shell") return "supportsShell";
  if (key === "binary_execution") return "supportsBinary";
  if (key === "browser") return "supportsBrowser";
  if (key === "long_running_process") return "supportsLongRunning";
  return "supportsPersistent";
}

export function OperatorEnvironmentFormDrawer({
  open,
  editing,
  form,
  capabilityPackIds,
  saving,
  onClose,
  onSubmit,
}: {
  open: boolean;
  editing: boolean;
  form: FormInstance<EnvironmentFormValues>;
  capabilityPackIds: readonly string[];
  saving: boolean;
  onClose: () => void;
  onSubmit: (values: EnvironmentFormValues) => void;
}) {
  const { L } = useI18n();
  const remoteEnabled = Form.useWatch("remote_enabled", form);
  return (
    <Drawer
      open={open}
      size={680}
      title={editing ? L("operatorTools.env.form.editTitle") : L("operatorTools.env.form.newTitle")}
      destroyOnHidden
      onClose={onClose}
      extra={<Button type="primary" loading={saving} onClick={() => form.submit()}>{L("operatorTools.common.save")}</Button>}
    >
      <Form form={form} layout="vertical" onFinish={onSubmit}>
        <Row gutter={16}>
          <Col xs={24} md={12}>
            <Form.Item name="profile_id" label={L("operatorTools.env.form.profileId")} extra={L("operatorTools.env.form.profileIdHint")} rules={[{ required: true, message: L("operatorTools.env.form.profileRequired") }]}>
              <Input disabled={editing} placeholder="competition-vm" />
            </Form.Item>
          </Col>
          <Col xs={24} md={12}>
            <Form.Item name="title" label={L("operatorTools.env.form.title")}><Input placeholder="Organizer Competition VM" /></Form.Item>
          </Col>
        </Row>
        <Form.Item name="description" label={L("operatorTools.env.form.description")}><Input.TextArea rows={2} /></Form.Item>
        <Row gutter={16}>
          <Col xs={24} md={8}><Form.Item name="kind" label={L("operatorTools.env.form.kind")}><Select options={KINDS.map((value) => ({ value, label: L(`operatorTools.env.kind.${value}`) }))} /></Form.Item></Col>
          <Col xs={24} md={8}><Form.Item name="environment_id" label={L("operatorTools.env.form.environmentId")} extra={L("operatorTools.env.form.environmentIdHint")}><Input placeholder="runtime-v3-competition-vm" /></Form.Item></Col>
          <Col xs={24} md={8}><Form.Item name="approval_policy" label={L("operatorTools.env.form.approvalPolicy")}><Select options={[{ value: "manual", label: L("operatorTools.env.form.approvalManual") }, { value: "auto", label: L("operatorTools.env.form.approvalAuto") }]} /></Form.Item></Col>
        </Row>
        <Row gutter={16}>
          <Col xs={24} md={12}><Form.Item name="network_policy" label={L("operatorTools.env.form.networkPolicy")}><Input /></Form.Item></Col>
          <Col xs={24} md={12}><Form.Item name="filesystem_policy" label={L("operatorTools.env.form.filesystemPolicy")}><Input /></Form.Item></Col>
        </Row>
        <Form.Item label={L("operatorTools.env.form.capabilities")}>
          <Space wrap>
            {CAPABILITY_KEYS.map((key) => {
              const label = L(`operatorTools.env.form.${capabilityLabelKey(key)}`);
              return (
                <Form.Item key={key} name={`supports_${key}`} valuePropName="checked" noStyle>
                  <Switch checkedChildren={label} unCheckedChildren={label} />
                </Form.Item>
              );
            })}
          </Space>
        </Form.Item>
        <Form.Item name="allowed_packs" label={L("operatorTools.env.form.allowedPacks")} extra={L("operatorTools.env.form.allowedPacksHint")}>
          <Select mode="multiple" allowClear options={capabilityPackIds.map((value) => ({ value, label: value }))} />
        </Form.Item>
        <Form.Item name="available_providers" label={L("operatorTools.env.form.availableProviders")}>
          <Select mode="multiple" allowClear options={PROVIDERS.map((value) => ({ value, label: value }))} />
        </Form.Item>
        <Form.Item name="remote_enabled" label={L("operatorTools.env.form.remoteEnabled")} valuePropName="checked" extra={L("operatorTools.env.form.remoteHint")}>
          <Switch />
        </Form.Item>
        {remoteEnabled ? <OperatorEnvironmentRemoteSshFields /> : null}
      </Form>
    </Drawer>
  );
}

import {
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ReloadOutlined,
} from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Col,
  Drawer,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from "antd";
import type { TableColumnsType } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  OperatorEnvironmentKind,
  OperatorEnvironmentProfile,
  OperatorEnvironmentProfilesResponse,
} from "../../types";


const { Text } = Typography;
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


type EnvironmentFormValues = {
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
  remote_workspace: string;
};


function remoteShell(record: OperatorEnvironmentProfile): Record<string, unknown> {
  const value = record.limits.remote_shell;
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}


export function OperatorEnvironmentProfilesPanel() {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [form] = Form.useForm<EnvironmentFormValues>();
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<OperatorEnvironmentProfile | null>(null);
  const remoteEnabled = Form.useWatch("remote_enabled", form);
  const query = useQuery({
    queryKey: netsecQueryKeys.global.operatorEnvironmentProfiles,
    queryFn: () => api.operatorEnvironmentProfiles() as Promise<OperatorEnvironmentProfilesResponse>,
  });
  const refreshDependants = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.operatorEnvironmentProfiles }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.toolInventory }),
      queryClient.invalidateQueries({ queryKey: ["runtime-v3-catalog"] }),
      queryClient.invalidateQueries({ queryKey: ["product-v3", "resource-catalog"] }),
    ]);
  };
  const save = useMutation({
    mutationFn: async (values: EnvironmentFormValues) => {
      const limits: Record<string, unknown> = {
        ...(editing?.limits || {}),
        approval_policy: values.approval_policy || "manual",
      };
      delete limits.remote_shell;
      if (values.remote_enabled) {
        limits.remote_shell = {
          host: values.remote_host.trim(),
          user: values.remote_user.trim(),
          port: Number(values.remote_port || 22),
          known_hosts_file: values.remote_known_hosts.trim(),
          identity_file: values.remote_identity.trim(),
          remote_workspace: values.remote_workspace.trim() || "/workspace",
        };
      }
      return api.upsertOperatorEnvironmentProfile(values.profile_id.trim(), {
        profile: {
          title: values.title || "",
          description: values.description || "",
          kind: values.kind,
          environment_id: (values.environment_id || "").trim(),
          workspace: editing?.workspace || "",
          network_policy: values.network_policy || "operator_trusted",
          filesystem_policy: values.filesystem_policy || "run_workspace",
          supports_shell: Boolean(values.supports_shell),
          supports_browser: Boolean(values.supports_browser),
          supports_binary_execution: Boolean(values.supports_binary_execution),
          supports_long_running_process: Boolean(values.supports_long_running_process),
          supports_persistent_workspace: Boolean(values.supports_persistent_workspace),
          allowed_packs: values.allowed_packs || [],
          available_providers: values.available_providers || [],
          limits,
        },
        actor_id: "operator",
        reason: editing ? "operator updated execution environment profile" : "operator added execution environment profile",
      }) as Promise<OperatorEnvironmentProfilesResponse>;
    },
    onSuccess: async () => {
      message.success(L("operatorTools.common.saved"));
      setOpen(false);
      await refreshDependants();
    },
    onError: (error) => message.error(`${L("operatorTools.common.saveFailed")}: ${userFacingErrorMessage(error, L)}`),
  });
  const remove = useMutation({
    mutationFn: (profileId: string) => api.deleteOperatorEnvironmentProfile(profileId),
    onSuccess: async () => {
      message.success(L("operatorTools.common.deleted"));
      await refreshDependants();
    },
    onError: (error) => message.error(`${L("operatorTools.common.deleteFailed")}: ${userFacingErrorMessage(error, L)}`),
  });

  const openCreate = () => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({
      profile_id: "",
      title: "",
      description: "",
      kind: "hybrid",
      environment_id: "",
      network_policy: "operator_trusted",
      filesystem_policy: "run_workspace",
      supports_shell: true,
      supports_browser: false,
      supports_binary_execution: true,
      supports_long_running_process: true,
      supports_persistent_workspace: true,
      allowed_packs: ["exec-whitebox"],
      available_providers: ["internal_service", "native_process", "python_runtime"],
      approval_policy: "manual",
      remote_enabled: true,
      remote_user: "kali",
      remote_port: 22,
      remote_workspace: "/workspace",
      remote_host: "",
      remote_known_hosts: "",
      remote_identity: "",
    });
    setOpen(true);
  };
  const openEdit = (record: OperatorEnvironmentProfile) => {
    const remote = remoteShell(record);
    setEditing(record);
    form.resetFields();
    form.setFieldsValue({
      profile_id: record.profile_id,
      title: record.title,
      description: record.description,
      kind: record.kind,
      environment_id: record.environment_id,
      network_policy: record.network_policy,
      filesystem_policy: record.filesystem_policy,
      supports_shell: record.supports_shell,
      supports_browser: record.supports_browser,
      supports_binary_execution: record.supports_binary_execution,
      supports_long_running_process: record.supports_long_running_process,
      supports_persistent_workspace: record.supports_persistent_workspace,
      allowed_packs: record.allowed_packs,
      available_providers: record.available_providers,
      approval_policy: String(record.limits.approval_policy || "manual") === "auto" ? "auto" : "manual",
      remote_enabled: Object.keys(remote).length > 0,
      remote_host: String(remote.host || ""),
      remote_user: String(remote.user || ""),
      remote_port: Number(remote.port || 22),
      remote_known_hosts: String(remote.known_hosts_file || ""),
      remote_identity: String(remote.identity_file || ""),
      remote_workspace: String(remote.remote_workspace || "/workspace"),
    });
    setOpen(true);
  };

  const columns: TableColumnsType<OperatorEnvironmentProfile> = [
    {
      title: L("operatorTools.env.columns.profile"),
      key: "profile",
      width: 190,
      render: (_, record) => (
        <Space orientation="vertical" size={0}>
          <Text strong>{record.title || record.profile_id}</Text>
          <Text type="secondary" code>{record.profile_id}</Text>
          {record.description ? <Text type="secondary" ellipsis={{ tooltip: record.description }}>{record.description}</Text> : null}
        </Space>
      ),
    },
    {
      title: L("operatorTools.env.columns.execution"),
      key: "execution",
      width: 160,
      render: (_, record) => {
        const remote = remoteShell(record);
        return (
          <Space orientation="vertical" size={1}>
            <Tag color={record.remote_access === "ssh_remote_vm" ? "blue" : "default"}>
              {L(`operatorTools.env.remote.${record.remote_access === "ssh_remote_vm" ? "ssh_remote_vm" : record.remote_access === "container" ? "container" : record.remote_access === "platform_sandbox" ? "platform_sandbox" : record.remote_access === "remote_mcp" ? "remote_mcp" : "local"}`)}
            </Tag>
            {record.remote_access === "ssh_remote_vm" ? (
              <Text type="secondary" ellipsis={{ tooltip: `${String(remote.user || "")}@${String(remote.host || "")}:${String(remote.port || 22)}` }}>
                {String(remote.user || "ssh")}@{String(remote.host || "")}:{String(remote.port || 22)}
              </Text>
            ) : <Text type="secondary">{record.environment_id}</Text>}
          </Space>
        );
      },
    },
    {
      title: L("operatorTools.env.columns.packs"),
      key: "packs",
      width: 100,
      render: (_, record) => record.allowed_packs.length
        ? <Tag>{record.allowed_packs.length}</Tag>
        : <Text type="secondary">All</Text>,
    },
    {
      title: L("operatorTools.env.columns.source"),
      dataIndex: "source",
      key: "source",
      width: 100,
      render: (value: string) => <Tag color={value === "operator" ? "processing" : "default"}>{L(`operatorTools.env.source.${value === "operator" ? "operator" : "committed"}`)}</Tag>,
    },
    {
      title: L("operatorTools.env.columns.actions"),
      key: "actions",
      width: 88,
      fixed: "right",
      render: (_, record) => (
        <Space size={4}>
          <Button aria-label={L("operatorTools.common.edit")} icon={<EditOutlined />} size="small" onClick={() => openEdit(record)} />
          {record.source === "operator" ? (
            <Popconfirm title={L("operatorTools.common.deleteConfirm")} onConfirm={() => remove.mutate(record.profile_id)}>
              <Button aria-label={L("operatorTools.common.delete")} danger icon={<DeleteOutlined />} size="small" loading={remove.isPending} />
            </Popconfirm>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <section className="operator-tool-source-panel">
      <div className="operator-tool-source-head">
        <div>
          <h4>{L("operatorTools.env.title")}</h4>
          <p>{L("operatorTools.env.description")}</p>
        </div>
        <Space wrap>
          <Button icon={<ReloadOutlined />} loading={query.isFetching} onClick={() => void query.refetch()}>{L("operatorTools.common.refresh")}</Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>{L("operatorTools.env.add")}</Button>
        </Space>
      </div>
      {query.isError ? (
        <Alert type="error" showIcon message={L("operatorTools.common.saveFailed")} description={userFacingErrorMessage(query.error, L)} />
      ) : null}
      <Table
        rowKey="profile_id"
        columns={columns}
        dataSource={query.data?.profiles || []}
        loading={query.isLoading}
        size="middle"
        pagination={false}
        tableLayout="fixed"
        scroll={{ x: 638 }}
        locale={{ emptyText: L("operatorTools.env.empty") }}
      />
      <Drawer
        open={open}
        width={680}
        title={editing ? L("operatorTools.env.form.editTitle") : L("operatorTools.env.form.newTitle")}
        destroyOnHidden
        onClose={() => setOpen(false)}
        extra={<Button type="primary" loading={save.isPending} onClick={() => form.submit()}>{L("operatorTools.common.save")}</Button>}
      >
        <Form form={form} layout="vertical" onFinish={(values) => save.mutate(values)}>
          <Row gutter={16}>
            <Col xs={24} md={12}>
              <Form.Item name="profile_id" label={L("operatorTools.env.form.profileId")} extra={L("operatorTools.env.form.profileIdHint")} rules={[{ required: true, message: L("operatorTools.env.form.profileRequired") }]}>
                <Input disabled={Boolean(editing)} placeholder="competition-vm" />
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
              {(["shell", "binary_execution", "browser", "long_running_process", "persistent_workspace"] as const).map((key) => (
                <Form.Item key={key} name={`supports_${key}`} valuePropName="checked" noStyle>
                  <Switch checkedChildren={L(`operatorTools.env.form.${key === "shell" ? "supportsShell" : key === "binary_execution" ? "supportsBinary" : key === "browser" ? "supportsBrowser" : key === "long_running_process" ? "supportsLongRunning" : "supportsPersistent"}`)} unCheckedChildren={L(`operatorTools.env.form.${key === "shell" ? "supportsShell" : key === "binary_execution" ? "supportsBinary" : key === "browser" ? "supportsBrowser" : key === "long_running_process" ? "supportsLongRunning" : "supportsPersistent"}`)} />
                </Form.Item>
              ))}
            </Space>
          </Form.Item>
          <Form.Item name="allowed_packs" label={L("operatorTools.env.form.allowedPacks")} extra={L("operatorTools.env.form.allowedPacksHint")}>
            <Select mode="multiple" allowClear options={(query.data?.capability_pack_ids || []).map((value) => ({ value, label: value }))} />
          </Form.Item>
          <Form.Item name="available_providers" label={L("operatorTools.env.form.availableProviders")}>
            <Select mode="multiple" allowClear options={PROVIDERS.map((value) => ({ value, label: value }))} />
          </Form.Item>
          <Form.Item name="remote_enabled" label={L("operatorTools.env.form.remoteEnabled")} valuePropName="checked" extra={L("operatorTools.env.form.remoteHint")}>
            <Switch />
          </Form.Item>
          {remoteEnabled ? (
            <>
              <Row gutter={16}>
                <Col xs={24} md={14}><Form.Item name="remote_host" label={L("operatorTools.env.form.remoteHost")} rules={[{ required: true, message: L("operatorTools.env.form.remoteRequired") }]}><Input placeholder="10.0.0.10" /></Form.Item></Col>
                <Col xs={12} md={5}><Form.Item name="remote_port" label={L("operatorTools.env.form.remotePort")}><InputNumber min={1} max={65535} style={{ width: "100%" }} /></Form.Item></Col>
                <Col xs={12} md={5}><Form.Item name="remote_user" label={L("operatorTools.env.form.remoteUser")}><Input placeholder="kali" /></Form.Item></Col>
              </Row>
              <Row gutter={16}>
                <Col xs={24} md={12}><Form.Item name="remote_known_hosts" label={L("operatorTools.env.form.remoteKnownHosts")} rules={[{ required: true, message: L("operatorTools.env.form.remoteRequired") }]}><Input placeholder="/home/kali/.ssh/known_hosts" /></Form.Item></Col>
                <Col xs={24} md={12}><Form.Item name="remote_identity" label={L("operatorTools.env.form.remoteIdentity")}><Input placeholder="/home/kali/.ssh/id_ed25519" /></Form.Item></Col>
              </Row>
              <Form.Item name="remote_workspace" label={L("operatorTools.env.form.remoteWorkspace")} extra={L("operatorTools.env.form.remoteWorkspaceHint")}><Input placeholder="/home/competitor/netsec" /></Form.Item>
            </>
          ) : null}
        </Form>
      </Drawer>
    </section>
  );
}

import {
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
} from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Form,
  Popconfirm,
  Space,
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
  OperatorEnvironmentProfile,
  OperatorEnvironmentProfilesResponse,
  OperatorEnvironmentReadinessResponse,
} from "../../types";
import {
  OperatorEnvironmentFormDrawer,
  type EnvironmentFormValues,
} from "./OperatorEnvironmentFormDrawer";
import { OperatorEnvironmentReadinessModal } from "./OperatorEnvironmentReadinessModal";


const { Text } = Typography;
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
  const [readinessProfile, setReadinessProfile] = useState<OperatorEnvironmentProfile | null>(null);
  const readinessProfileId = readinessProfile?.profile_id || "";
  const query = useQuery({
    queryKey: netsecQueryKeys.global.operatorEnvironmentProfiles,
    queryFn: () => api.operatorEnvironmentProfiles() as Promise<OperatorEnvironmentProfilesResponse>,
  });
  const readinessQuery = useQuery({
    queryKey: ["runtime-v3-environment-readiness", readinessProfileId],
    queryFn: () => api.operatorEnvironmentReadiness(readinessProfileId, true) as Promise<OperatorEnvironmentReadinessResponse>,
    enabled: Boolean(readinessProfileId),
    staleTime: 0,
    gcTime: 0,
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
          certificate_file: values.remote_certificate.trim(),
          proxy_jump: values.remote_proxy_jump.trim(),
          identities_only: Boolean(values.remote_identities_only),
          remote_workspace: values.remote_workspace.trim() || "/workspace",
          capability_worker: Boolean(values.remote_capability_worker),
          browser_worker: Boolean(values.remote_browser_worker),
          browser_executable: values.remote_browser_executable.trim(),
          python_binary: values.remote_python_binary.trim() || "python3",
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
      remote_certificate: "",
      remote_proxy_jump: "",
      remote_identities_only: false,
      remote_capability_worker: false,
      remote_browser_worker: false,
      remote_browser_executable: "",
      remote_python_binary: "python3",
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
      remote_certificate: String(remote.certificate_file || ""),
      remote_proxy_jump: String(remote.proxy_jump || ""),
      remote_identities_only: Boolean(remote.identities_only),
      remote_workspace: String(remote.remote_workspace || "/workspace"),
      remote_capability_worker: Boolean(remote.capability_worker),
      remote_browser_worker: Boolean(remote.browser_worker),
      remote_browser_executable: String(remote.browser_executable || ""),
      remote_python_binary: String(remote.python_binary || "python3"),
    });
    setOpen(true);
  };

  const columns: TableColumnsType<OperatorEnvironmentProfile> = [
    {
      title: L("operatorTools.env.columns.profile"),
      key: "profile",
      width: 170,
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
      width: 140,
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
      width: 90,
      render: (_, record) => record.allowed_packs.length
        ? <Tag>{record.allowed_packs.length}</Tag>
        : <Text type="secondary">All</Text>,
    },
    {
      title: L("operatorTools.env.columns.source"),
      dataIndex: "source",
      key: "source",
      width: 90,
      render: (value: string) => <Tag color={value === "operator" ? "processing" : "default"}>{L(`operatorTools.env.source.${value === "operator" ? "operator" : "committed"}`)}</Tag>,
    },
    {
      title: L("operatorTools.env.columns.actions"),
      key: "actions",
      width: 124,
      fixed: "right",
      render: (_, record) => (
        <Space size={4}>
          <Button
            aria-label={L("operatorTools.env.readiness.action")}
            title={L("operatorTools.env.readiness.action")}
            icon={<SafetyCertificateOutlined />}
            size="small"
            loading={readinessQuery.isFetching && readinessProfileId === record.profile_id}
            onClick={() => setReadinessProfile(record)}
          />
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
  const readiness = readinessQuery.data;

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
        <Alert type="error" showIcon title={L("operatorTools.common.saveFailed")} description={userFacingErrorMessage(query.error, L)} />
      ) : null}
      <Table
        rowKey="profile_id"
        columns={columns}
        dataSource={query.data?.profiles || []}
        loading={query.isLoading}
        size="middle"
        pagination={false}
        tableLayout="fixed"
        scroll={{ x: 614 }}
        locale={{ emptyText: L("operatorTools.env.empty") }}
      />
      <OperatorEnvironmentFormDrawer
        open={open}
        editing={Boolean(editing)}
        form={form}
        capabilityPackIds={query.data?.capability_pack_ids || []}
        saving={save.isPending}
        onClose={() => setOpen(false)}
        onSubmit={(values) => save.mutate(values)}
      />
      <OperatorEnvironmentReadinessModal
        profile={readinessProfile}
        readiness={readiness}
        loading={readinessQuery.isLoading}
        refreshing={readinessQuery.isFetching}
        failed={readinessQuery.isError}
        error={readinessQuery.error}
        onClose={() => setReadinessProfile(null)}
        onRecheck={() => void readinessQuery.refetch()}
      />
    </section>
  );
}

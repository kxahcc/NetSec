import { DeleteOutlined, EditOutlined, LinkOutlined, PlusOutlined, ReloadOutlined, UploadOutlined } from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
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
  ExternalCliTool,
  OperatorEnvironmentProfilesResponse,
  OperatorExternalCliToolsResponse,
} from "../../types";
import { OperatorExternalCliActivationModal } from "./OperatorExternalCliActivationModal";
import { OperatorExternalCliImportModal } from "./OperatorExternalCliImportModal";
import { OperatorExternalCliToolDrawer } from "./OperatorExternalCliToolDrawer";
const { Text } = Typography;
function effectColor(effect: string): string {
  if (effect === "read_only") return "green";
  if (effect === "external_side_effect") return "orange";
  return "red";
}
export function OperatorExternalCliToolsPanel() {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<ExternalCliTool | null>(null);
  const [activationPack, setActivationPack] = useState("");
  const [importOpen, setImportOpen] = useState(false);
  const toolsQuery = useQuery({
    queryKey: netsecQueryKeys.global.operatorExternalCliTools,
    queryFn: () => api.operatorExternalCliTools() as Promise<OperatorExternalCliToolsResponse>,
  });
  const profilesQuery = useQuery({
    queryKey: netsecQueryKeys.global.operatorEnvironmentProfiles,
    queryFn: () => api.operatorEnvironmentProfiles() as Promise<OperatorEnvironmentProfilesResponse>,
  });
  const profiles = profilesQuery.data?.profiles || [];
  const refreshDependants = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.operatorExternalCliTools }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.operatorEnvironmentProfiles }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.toolInventory }),
      queryClient.invalidateQueries({ queryKey: ["runtime-v3-catalog"] }),
      queryClient.invalidateQueries({ queryKey: ["product-v3"] }),
    ]);
  };
  const save = useMutation({
    mutationFn: (tool: ExternalCliTool) =>
      api.upsertOperatorExternalCliTool(tool.capability_id, {
        tool,
        actor_id: "operator",
        reason: editing ? "operator updated external CLI tool" : "operator added external CLI tool",
      }) as Promise<OperatorExternalCliToolsResponse>,
    onSuccess: async (_response, tool) => {
      message.success(L("operatorTools.cli.form.savedNext", { pack: tool.pack_id }));
      setOpen(false);
      await refreshDependants();
    },
    onError: (error) => message.error(`${L("operatorTools.common.saveFailed")}: ${userFacingErrorMessage(error, L)}`),
  });
  const remove = useMutation({
    mutationFn: (capabilityId: string) => api.deleteOperatorExternalCliTool(capabilityId),
    onSuccess: async () => {
      message.success(L("operatorTools.common.deleted"));
      await refreshDependants();
    },
    onError: (error) => message.error(`${L("operatorTools.common.deleteFailed")}: ${userFacingErrorMessage(error, L)}`),
  });
  const openCreate = () => {
    setEditing(null);
    setOpen(true);
  };
  const openEdit = (tool: ExternalCliTool) => {
    setEditing(tool);
    setOpen(true);
  };

  const columns: TableColumnsType<OperatorExternalCliToolsResponse["tools"][number]> = [
    {
      title: L("operatorTools.cli.columns.tool"),
      key: "tool",
      width: 170,
      render: (_, row) => (
        <Space orientation="vertical" size={0}>
          <Text strong>{row.tool.title || row.tool.capability_id}</Text>
          <Text type="secondary" code>{row.tool.capability_id}</Text>
          {row.tool.description ? <Text type="secondary" ellipsis={{ tooltip: row.tool.description }}>{row.tool.description}</Text> : null}
        </Space>
      ),
    },
    {
      title: L("operatorTools.cli.columns.packCommand"),
      key: "pack",
      width: 120,
      render: (_, row) => (
        <Space orientation="vertical" size={1}>
          <Tag color="blue">{row.tool.pack_id}</Tag>
          <Text code ellipsis={{ tooltip: row.tool.command.join(" ") }}>{row.tool.command[0]}</Text>
        </Space>
      ),
    },
    {
      title: L("operatorTools.cli.columns.policy"),
      key: "policy",
      width: 130,
      render: (_, row) => (
        <Space wrap size={[4, 4]}>
          <Tag color={effectColor(row.tool.effect_class)}>{L(`operatorTools.cli.effect.${row.tool.effect_class}`)}</Tag>
          <Tag>{L(`operatorTools.cli.scope.${row.tool.scope_type}`)}</Tag>
          <Tag color={row.tool.risk === "low" ? "green" : row.tool.risk === "critical" ? "magenta" : "orange"}>
            {L(`operatorTools.cli.risk.${row.tool.risk}`)}
          </Tag>
        </Space>
      ),
    },
    {
      title: L("operatorTools.cli.columns.state"),
      key: "state",
      width: 100,
      render: (_, row) => (
        <Space orientation="vertical" size={1}>
          <Tag color={row.tool.enabled ? "success" : "default"}>
            {row.tool.enabled ? L("operatorTools.cli.enabled") : L("operatorTools.cli.disabled")}
          </Tag>
          <Tag color={row.source === "operator" ? "processing" : "default"}>
            {L(`operatorTools.cli.source.${row.source === "operator" ? "operator" : "committed"}`)}
          </Tag>
          <Tag color={profiles.some((profile) => profile.allowed_packs.includes(row.tool.pack_id)) ? "blue" : "warning"}>
            {L("operatorTools.cli.environmentCoverage", {
              count: profiles.filter((profile) => profile.allowed_packs.includes(row.tool.pack_id)).length,
            })}
          </Tag>
        </Space>
      ),
    },
    {
      title: L("operatorTools.cli.columns.actions"),
      key: "actions",
      width: 80,
      fixed: "right",
      render: (_, row) => (
        <Space size={4}>
          <Button
            aria-label={L("operatorTools.cli.activation.action")}
            icon={<LinkOutlined />}
            size="small"
            onClick={() => setActivationPack(row.tool.pack_id)}
          />
          <Button aria-label={L("operatorTools.common.edit")} icon={<EditOutlined />} size="small" onClick={() => openEdit(row.tool)} />
          {row.source === "operator" ? (
            <Popconfirm title={L("operatorTools.common.deleteConfirm")} onConfirm={() => remove.mutate(row.tool.capability_id)}>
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
          <h4>{L("operatorTools.cli.title")}</h4>
          <p>{L("operatorTools.cli.description")}</p>
        </div>
        <Space wrap>
          <Button icon={<ReloadOutlined />} loading={toolsQuery.isFetching} onClick={() => void toolsQuery.refetch()}>
            {L("operatorTools.common.refresh")}
          </Button>
          <Button icon={<UploadOutlined />} onClick={() => setImportOpen(true)}>
            {L("operatorTools.cli.importAction")}
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
            {L("operatorTools.cli.add")}
          </Button>
        </Space>
      </div>
      {toolsQuery.isError ? (
        <Alert type="error" showIcon message={L("operatorTools.common.saveFailed")} description={userFacingErrorMessage(toolsQuery.error, L)} />
      ) : null}
      <Table
        rowKey={(row) => row.tool.capability_id}
        columns={columns}
        dataSource={toolsQuery.data?.tools || []}
        loading={toolsQuery.isLoading}
        size="middle"
        pagination={false}
        tableLayout="fixed"
        scroll={{ x: 600 }}
        locale={{ emptyText: L("operatorTools.cli.empty") }}
      />
      <OperatorExternalCliToolDrawer
        open={open}
        editing={editing}
        profiles={profiles}
        saving={save.isPending}
        onClose={() => setOpen(false)}
        onSave={(tool) => save.mutate(tool)}
      />
      <OperatorExternalCliActivationModal
        open={Boolean(activationPack)}
        packId={activationPack}
        profiles={profiles}
        onClose={() => setActivationPack("")}
        onActivated={refreshDependants}
      />
      <OperatorExternalCliImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={refreshDependants}
      />
    </section>
  );
}

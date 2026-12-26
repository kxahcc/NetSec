import {
  Alert,
  App as AntApp,
  Table,
} from "antd";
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
import { OperatorExternalCliToolbar } from "./OperatorExternalCliToolbar";
import { OperatorExternalCliToolDrawer } from "./OperatorExternalCliToolDrawer";
import { OperatorEnvironmentExecutableDiscoveryModal } from "./OperatorEnvironmentExecutableDiscoveryModal";
import { buildOperatorExternalCliColumns } from "./operator-external-cli-columns";
export function OperatorExternalCliToolsPanel() {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<ExternalCliTool | null>(null);
  const [initialDraft, setInitialDraft] = useState<ExternalCliTool | null>(null);
  const [activationPack, setActivationPack] = useState("");
  const [importOpen, setImportOpen] = useState(false);
  const [discoveryOpen, setDiscoveryOpen] = useState(false);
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
    setInitialDraft(null);
    setOpen(true);
  };
  const openEdit = (tool: ExternalCliTool) => {
    setEditing(tool);
    setInitialDraft(null);
    setOpen(true);
  };
  const openDiscoveredDraft = (tool: ExternalCliTool) => {
    setEditing(null);
    setInitialDraft(tool);
    setOpen(true);
  };

  const columns = buildOperatorExternalCliColumns({
    L,
    profiles,
    onActivate: setActivationPack,
    onEdit: openEdit,
    onRemove: (capabilityId) => remove.mutate(capabilityId),
    removing: remove.isPending,
  });

  return (
    <section className="operator-tool-source-panel">
      <div className="operator-tool-source-head">
        <div>
          <h4>{L("operatorTools.cli.title")}</h4>
          <p>{L("operatorTools.cli.description")}</p>
        </div>
        <OperatorExternalCliToolbar
          refreshing={toolsQuery.isFetching}
          onRefresh={() => void toolsQuery.refetch()}
          onDiscover={() => setDiscoveryOpen(true)}
          onImport={() => setImportOpen(true)}
          onAdd={openCreate}
        />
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
        initialDraft={initialDraft}
        profiles={profiles}
        saving={save.isPending}
        onClose={() => setOpen(false)}
        onSave={(tool) => save.mutate(tool)}
      />
      <OperatorEnvironmentExecutableDiscoveryModal
        open={discoveryOpen}
        profiles={profiles}
        existingTools={(toolsQuery.data?.tools || []).map((row) => row.tool)}
        onClose={() => setDiscoveryOpen(false)}
        onChoose={openDiscoveredDraft}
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

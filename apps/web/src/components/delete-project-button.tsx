import { DeleteOutlined } from "@ant-design/icons";
import { App as AntApp, Button } from "antd";
import { useQueryClient } from "@tanstack/react-query";

import { useI18n } from "../i18n";
import { userFacingErrorMessage } from "../product/error-message";
import { productApi } from "../product/product-api";
import { productQueryKeys } from "../product/product-query-keys";
import type { ProductView } from "../types/product-v3";

export function DeleteProjectButton({
  project,
  compact = false,
  onDeleted,
}: {
  project: Pick<ProductView, "project_id" | "title">;
  compact?: boolean;
  onDeleted?: (projectId: string) => void;
}) {
  const { L } = useI18n();
  const { modal, message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const title = project.title || project.project_id;

  const confirmDelete = () => modal.confirm({
    title: L("r3.common.deleteProjectTitle", { title }),
    content: L("r3.common.deleteProjectDescription"),
    okText: L("r3.common.delete"),
    cancelText: L("r3.common.cancel"),
    okButtonProps: { danger: true },
    onOk: async () => {
      try {
        await productApi.deleteProject(project.project_id);
        onDeleted?.(project.project_id);
        queryClient.setQueryData<ProductView[]>(
          productQueryKeys.projects,
          (current) => current?.filter((item) => item.project_id !== project.project_id),
        );
        queryClient.removeQueries({
          predicate: (query) => query.queryKey.some((part) => part === project.project_id),
        });
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: productQueryKeys.projects }),
          queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] }),
        ]);
        message.success(L("r3.common.deleteProjectSuccess", { title }));
      } catch (error) {
        message.error(userFacingErrorMessage(error, L));
      }
    },
  });

  return (
    <Button
      className="r3-record-delete-button"
      danger
      size="small"
      type={compact ? "text" : "default"}
      icon={<DeleteOutlined />}
      aria-label={L("r3.common.deleteProjectAria", { title })}
      onMouseDown={(event) => event.stopPropagation()}
      onClick={(event) => {
        event.stopPropagation();
        confirmDelete();
      }}
    >
      {compact ? null : L("r3.common.delete")}
    </Button>
  );
}

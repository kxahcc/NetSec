import { DeleteOutlined } from "@ant-design/icons";
import { App as AntApp, Button } from "antd";
import { useQueryClient } from "@tanstack/react-query";

import { useI18n } from "../i18n";
import { userFacingErrorMessage } from "../product/error-message";
import { productApi } from "../product/product-api";
import type { WorkSessionRecord } from "../types/product-v3";

export function DeleteWorkSessionButton({
  session,
  title,
  compact = true,
  onDeleted,
}: {
  session: Pick<WorkSessionRecord, "work_session_id">;
  title: string;
  compact?: boolean;
  onDeleted?: (workSessionId: string) => void;
}) {
  const { L } = useI18n();
  const { modal, message } = AntApp.useApp();
  const queryClient = useQueryClient();

  const confirmDelete = () => modal.confirm({
    title: L("r3.common.deleteSessionTitle", { title }),
    content: L("r3.common.deleteSessionDescription"),
    okText: L("r3.common.delete"),
    cancelText: L("r3.common.cancel"),
    okButtonProps: { danger: true },
    onOk: async () => {
      try {
        await productApi.deleteWorkSession(session.work_session_id);
        onDeleted?.(session.work_session_id);
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ["product-v3"] }),
          queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] }),
        ]);
        message.success(L("r3.common.deleteSessionSuccess", { title }));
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
      type="text"
      icon={<DeleteOutlined />}
      aria-label={L("r3.common.deleteSessionAria", { title })}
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

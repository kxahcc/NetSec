import { PauseCircleOutlined, PlayCircleOutlined, StopOutlined } from "@ant-design/icons";
import { Alert, Button, Popconfirm } from "antd";
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { api } from "../api";
import { useI18n } from "../i18n";

export function RuntimeV3RunControls({
  runId,
  status,
}: {
  runId: string;
  status: string;
}) {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const control = useMutation({
    mutationFn: async (operation: "pause" | "resume" | "cancel") => {
      if (operation === "pause") return api.pauseRuntimeV3Run(runId);
      if (operation === "resume") return api.resumeRuntimeV3Run(runId);
      return api.cancelRuntimeV3Run(runId);
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view", runId] });
    },
  });
  const isActive = ["planned", "running"].includes(status);
  const isPaused = status === "paused";
  if (!runId || (!isActive && !isPaused)) return null;
  return (
    <>
      <div
        className="runtime-v3-run-actions"
        role="group"
        aria-label={L("runtimeV3.run.controls")}
      >
        {isActive ? (
          <Button
            icon={<PauseCircleOutlined />}
            loading={control.isPending}
            onClick={() => control.mutate("pause")}
          >
            {L("runtimeV3.run.pause")}
          </Button>
        ) : null}
        {isPaused ? (
          <Button
            type="primary"
            icon={<PlayCircleOutlined />}
            loading={control.isPending}
            onClick={() => control.mutate("resume")}
          >
            {L("runtimeV3.run.resume")}
          </Button>
        ) : null}
        <Popconfirm
          title={L("runtimeV3.run.cancelConfirm")}
          okText={L("runtimeV3.run.cancelOk")}
          cancelText={L("runtimeV3.run.cancelDismiss")}
          onConfirm={() => control.mutate("cancel")}
        >
          <Button
            danger
            icon={<StopOutlined />}
            loading={control.isPending}
          >
            {L("runtimeV3.run.cancel")}
          </Button>
        </Popconfirm>
      </div>
      {control.isError ? (
        <Alert type="error" showIcon message={(control.error as Error).message} />
      ) : null}
    </>
  );
}

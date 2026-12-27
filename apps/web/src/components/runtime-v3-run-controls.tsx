import { PauseCircleOutlined, PlayCircleOutlined, PlusCircleOutlined, StopOutlined } from "@ant-design/icons";
import { Alert, App as AntApp, Button, Popconfirm } from "antd";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../api";
import { useI18n } from "../i18n";
import type { RuntimeV3RunSummary } from "../types/runtime-v3";
import {
  RuntimeV3BudgetExtensionModal,
  type RuntimeV3BudgetExtensionRequest,
} from "./runtime-v3-budget-extension-modal";

export function RuntimeV3RunControls({
  runId,
  status,
  summary,
}: {
  runId: string;
  status?: string;
  summary?: RuntimeV3RunSummary | null;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [extensionOpen, setExtensionOpen] = useState(false);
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
  const extension = useMutation({
    mutationFn: (payload: RuntimeV3BudgetExtensionRequest) =>
      api.resumeRuntimeV3Run(runId, payload),
    onSuccess: async () => {
      setExtensionOpen(false);
      message.success(L("runtimeV3.run.topUpSuccess"));
      await queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view", runId] });
    },
  });
  const effectiveStatus = summary?.status || status || "";
  const isActive = ["planned", "running"].includes(effectiveStatus);
  const isPaused = effectiveStatus === "paused";
  const budgetExhausted = (
    summary?.status === "partial"
    && summary.terminal_reason === "budget_exhausted"
  );
  if (!runId || (!isActive && !isPaused && !budgetExhausted)) return null;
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
        {budgetExhausted && summary ? (
          <Button
            type="primary"
            icon={<PlusCircleOutlined />}
            onClick={() => setExtensionOpen(true)}
          >
            {L("runtimeV3.run.topUp")}
          </Button>
        ) : null}
        {!budgetExhausted ? (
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
        ) : null}
      </div>
      {control.isError ? (
        <Alert type="error" showIcon title={(control.error as Error).message} />
      ) : null}
      {budgetExhausted && summary ? (
        <RuntimeV3BudgetExtensionModal
          open={extensionOpen}
          summary={summary}
          submitting={extension.isPending}
          error={extension.error as Error | null}
          onCancel={() => {
            setExtensionOpen(false);
            extension.reset();
          }}
          onSubmit={(payload) => extension.mutate(payload)}
        />
      ) : null}
    </>
  );
}

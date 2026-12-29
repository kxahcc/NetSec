import {
  PauseCircleOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  SendOutlined,
  StopOutlined,
} from "@ant-design/icons";
import { Alert, App as AntApp, Button, Input, Popconfirm, Space, Tag, Typography } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { useI18n } from "../i18n";
import { userFacingErrorMessage } from "../product/error-message";
import { formatCount } from "../product/number-format";
import { productApi } from "../product/product-api";
import { productQueryKeys } from "../product/product-query-keys";
import { formatTimestamp } from "../product/time-format";
import type { SustainedOperationView } from "../types/product-v3";
import { MarkdownExcerpt } from "./markdown-view";
import {
  runtimeV3StatusLabel,
  runtimeV3TaskTypeLabel,
  runtimeV3TerminalReasonLabel,
} from "./runtime-v3-format";

const { Text } = Typography;

function durationLabel(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  const remainder = total % 60;
  if (minutes < 60) {
    return `${minutes}m ${String(remainder).padStart(2, "0")}s`;
  }
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${String(minutes % 60).padStart(2, "0")}m`;
}

function operationStatusColor(status: SustainedOperationView["status"]): string {
  if (status === "active") return "blue";
  if (status === "waiting") return "gold";
  if (status === "paused") return "default";
  if (status === "succeeded") return "green";
  if (status === "partial") return "gold";
  if (status === "failed") return "red";
  return "default";
}

function operationWaitReasonLabel(
  L: (key: string, params?: Record<string, string | number | boolean>) => string,
  reason: string,
): string {
  const raw = String(reason || "").trim();
  if (!raw) return "";
  const code = raw.split(":", 1)[0];
  const key = `r3.operation.waitReason.${code}`;
  const localized = L(key);
  return localized === key ? raw : localized;
}

export function SustainedOperationPanel({
  operationId,
}: {
  operationId: string;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [signalInput, setSignalInput] = useState("");
  const query = useQuery({
    queryKey: productQueryKeys.operation(operationId),
    queryFn: () => productApi.getRuntimeV3Operation(operationId),
    enabled: Boolean(operationId),
    refetchInterval: (current) => {
      const status = current.state.data?.status;
      return status && ["active", "waiting", "paused"].includes(status) ? 4000 : false;
    },
  });
  const operation = query.data || null;

  useEffect(() => {
    if (operation?.wait.signal) setSignalInput(operation.wait.signal);
  }, [operation?.wait.signal, operationId]);

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: productQueryKeys.operation(operationId) }),
      queryClient.invalidateQueries({ queryKey: ["product-v3", "project-operations"] }),
      queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] }),
      queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view"] }),
      queryClient.invalidateQueries({ queryKey: ["product-v3", "work-sessions"] }),
      queryClient.invalidateQueries({ queryKey: ["product-v3", "tasks"] }),
    ]);
  };

  const control = useMutation({
    mutationFn: async (action: "pause" | "resume" | "cancel" | "signal") => {
      if (action === "pause") return productApi.pauseRuntimeV3Operation(operationId);
      if (action === "resume") return productApi.resumeRuntimeV3Operation(operationId);
      if (action === "cancel") return productApi.cancelRuntimeV3Operation(operationId);
      return productApi.signalRuntimeV3Operation(operationId, signalInput.trim());
    },
    onSuccess: async (updated) => {
      queryClient.setQueryData(productQueryKeys.operation(operationId), updated);
      message.success(L("r3.operation.controlSuccess"));
      await invalidate();
    },
    onError: (error) => {
      message.error(userFacingErrorMessage(error, L, L("r3.operation.controlFailed")));
    },
  });

  if (!operationId) return null;
  if (query.isLoading && !operation) {
    return (
      <section className="panel r3-operation-panel">
        <Text type="secondary">{L("r3.state.loadingTitle")}</Text>
      </section>
    );
  }
  if (query.isError || !operation) {
    return (
      <section className="panel r3-operation-panel">
        <Alert
          type="warning"
          showIcon
          title={L("r3.operation.notFound")}
          description={query.isError ? userFacingErrorMessage(query.error, L) : undefined}
          action={<Button size="small" onClick={() => void query.refetch()}>{L("r3.common.retry")}</Button>}
        />
      </section>
    );
  }

  const runs = operation.runs || [];
  const hasCleanupIssue = (
    operation.cleanup.pending_run_ids.length > 0
    || operation.cleanup.unverified_run_ids.length > 0
  );
  return (
    <section className="panel r3-operation-panel" aria-label={L("r3.operation.title")}>
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.operation.eyebrow")}</p>
          <h2>{L("r3.operation.title")}</h2>
        </div>
        <Space wrap>
          <Tag color={operationStatusColor(operation.status)}>
            {L(`r3.operation.status.${operation.status}`)}
          </Tag>
          <Button
            size="small"
            icon={<ReloadOutlined />}
            loading={query.isFetching}
            onClick={() => void query.refetch()}
          >
            {L("r3.common.refresh")}
          </Button>
        </Space>
      </div>

      <div className="r3-operation-objective">
        <Text type="secondary">{L("r3.operation.objective")}</Text>
        <MarkdownExcerpt
          markdown={operation.objective}
          className="r3-operation-objective-markdown"
          collapsible
        />
        <Text type="secondary">
          {L("r3.operation.lastActivity")}: {formatTimestamp(operation.last_activity_at)}
        </Text>
        <Space wrap size={[6, 6]}>
          <Tag>{runtimeV3TaskTypeLabel(L, operation.task_type)}</Tag>
          <Tag>{L(`r3.professional.targetContext.${operation.target_context}`)}</Tag>
          <Tag color="purple">{L(`r3.professional.continuity.${operation.continuity_mode}`)}</Tag>
        </Space>
      </div>

      <div className="r3-operation-section-grid">
        <div className="r3-operation-summary-card">
          <Text strong>{L("r3.operation.currentRun")}</Text>
          <div className="r3-operation-value">
            {operation.current_run_id ? (
              <Tag color="blue">
                {runtimeV3StatusLabel(L, operation.current_run_status || "running")}
              </Tag>
            ) : (
              <Text type="secondary">{L("r3.operation.noCurrentRun")}</Text>
            )}
          </div>
          {operation.current_run_status ? (
            <Text type="secondary">
              {runtimeV3StatusLabel(L, operation.current_run_status)}
              {operation.current_run_terminal_reason
                ? ` · ${runtimeV3TerminalReasonLabel(L, operation.current_run_terminal_reason)}`
                : ""}
            </Text>
          ) : null}
        </div>
        <div className="r3-operation-summary-card">
          <Text strong>{L("r3.operation.waitTitle")}</Text>
          {operation.wait.kind || operation.wait.reason ? (
            <div className="r3-operation-wait">
              <Space wrap size={[6, 6]}>
                {operation.wait.kind ? <Tag color="gold">{L(`r3.operation.waitKind.${operation.wait.kind}`)}</Tag> : null}
                {operation.wait.signal ? <Tag>{operation.wait.signal}</Tag> : null}
              </Space>
              {operation.wait.reason ? (
                <Text title={operation.wait.reason}>
                  {L("r3.operation.waitReason")}: {operationWaitReasonLabel(L, operation.wait.reason)}
                </Text>
              ) : null}
              {operation.wait.next_wakeup_at ? (
                <Text type="secondary">{L("r3.operation.nextWakeup")}: {formatTimestamp(operation.wait.next_wakeup_at)}</Text>
              ) : null}
            </div>
          ) : <Text type="secondary">{L("r3.operation.waitNone")}</Text>}
        </div>
      </div>

      <div className="r3-operation-summary-card">
        <Text strong>{L("r3.operation.budgetTitle")}</Text>
        <div className="r3-operation-budget-grid">
          <div><span>{L("r3.operation.runs")}</span><strong>{formatCount(operation.budget.runs_started)} / {formatCount(operation.budget.max_runs)}</strong><small>{L("r3.operation.remainingRuns")}: {formatCount(operation.budget.remaining_runs)}</small></div>
          <div><span>{L("r3.operation.steps")}</span><strong>{formatCount(operation.budget.total_steps)} / {formatCount(operation.budget.max_total_steps)}</strong><small>{L("r3.operation.remainingSteps")}: {formatCount(operation.budget.remaining_steps)}</small></div>
          <div><span>{L("r3.operation.elapsed")}</span><strong>{durationLabel(operation.budget.elapsed_seconds)}</strong><small>{L("r3.operation.remaining")}: {durationLabel(operation.budget.remaining_seconds)}</small></div>
          <div><span>{L("r3.operation.maxResumeAttempts")}</span><strong>{formatCount(operation.policy.max_resume_attempts)}</strong><small>{L("r3.operation.retryBackoff")}: {durationLabel(operation.policy.retry_backoff_seconds)}</small></div>
        </div>
      </div>

      <Alert
        type={hasCleanupIssue ? "warning" : "info"}
        showIcon
        title={L("r3.operation.cleanupTitle")}
        description={hasCleanupIssue ? (
          <Space direction="vertical" size={2}>
            {operation.cleanup.pending_run_ids.length ? (
              <Text>{L("r3.operation.cleanupPending", { runs: String(operation.cleanup.pending_run_ids.length) })}</Text>
            ) : null}
            {operation.cleanup.unverified_run_ids.length ? (
              <Text>{L("r3.operation.cleanupUnverified", { runs: String(operation.cleanup.unverified_run_ids.length) })}</Text>
            ) : null}
          </Space>
        ) : L("r3.operation.cleanupClear")}
      />

      {operation.can_pause || operation.can_resume || operation.can_cancel || operation.can_signal ? (
        <div className="r3-operation-actions">
          <Space wrap>
            {operation.can_pause ? (
              <Button icon={<PauseCircleOutlined />} loading={control.isPending} onClick={() => control.mutate("pause")}>
                {L("r3.operation.pause")}
              </Button>
            ) : null}
            {operation.can_resume ? (
              <Button type="primary" icon={<PlayCircleOutlined />} loading={control.isPending} onClick={() => control.mutate("resume")}>
                {L("r3.operation.resume")}
              </Button>
            ) : null}
            {operation.can_cancel ? (
              <Popconfirm
                title={L("r3.operation.cancelConfirm")}
                okText={L("r3.operation.cancel")}
                cancelText={L("r3.operation.cancelDismiss")}
                onConfirm={() => control.mutate("cancel")}
              >
                <Button danger icon={<StopOutlined />} loading={control.isPending}>
                  {L("r3.operation.cancel")}
                </Button>
              </Popconfirm>
            ) : null}
            {operation.can_signal ? (
              <Space.Compact>
                <Input
                  aria-label={L("r3.operation.signalPlaceholder")}
                  placeholder={L("r3.operation.signalPlaceholder")}
                  value={signalInput}
                  onChange={(event) => setSignalInput(event.target.value)}
                />
                <Button
                  icon={<SendOutlined />}
                  loading={control.isPending}
                  disabled={!signalInput.trim()}
                  onClick={() => control.mutate("signal")}
                >
                  {L("r3.operation.signal")}
                </Button>
              </Space.Compact>
            ) : null}
          </Space>
        </div>
      ) : null}

      <div className="r3-operation-history">
        <Text strong>{L("r3.operation.runHistory")}</Text>
        {runs.length ? (
          <div className="r3-operation-run-list">
            {runs.map((run) => (
              <article className="r3-operation-run-row" key={run.run_id}>
                <span>{L("r3.operation.sequence")} {run.sequence}</span>
                <div>
                  <Text type="secondary">
                    {runtimeV3StatusLabel(L, run.status)}
                    {run.terminal_reason ? ` · ${runtimeV3TerminalReasonLabel(L, run.terminal_reason)}` : ""}
                  </Text>
                </div>
                <div>
                  <Text type="secondary">{L("r3.operation.steps")}: {formatCount(run.step_count)}</Text>
                  <Text type="secondary">{L("r3.operation.maxResumeAttempts")}: {formatCount(run.resume_attempts)}</Text>
                </div>
                <Text type="secondary">{formatTimestamp(run.updated_at)}</Text>
                {run.cleanup_pending || run.cleanup_unverified ? (
                  <Tag color="red">{run.cleanup_unverified ? L("analytics.harnessCleanupUnverified") : L("r3.operation.cleanupTitle")}</Tag>
                ) : null}
              </article>
            ))}
          </div>
        ) : <Text type="secondary">{L("r3.agent.noRuns")}</Text>}
        {operation.runs_truncated ? <Text type="secondary">{L("r3.operation.runsTruncated", { count: runs.length })}</Text> : null}
      </div>
    </section>
  );
}

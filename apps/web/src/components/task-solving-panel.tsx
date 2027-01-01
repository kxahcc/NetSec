import {
  SendOutlined,
  StopOutlined,
} from "@ant-design/icons";
import {
  Button,
  Input,
  Popconfirm,
  Space,
  Tag,
  Typography,
} from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "../api";
import { useI18n, type Localizer } from "../i18n";
import { formatCount, formatPercent } from "../product/number-format";
import { formatTimestamp } from "../product/time-format";
import type {
  RuntimeV3RunSummary,
  RuntimeV3TaskBoardView,
  TaskSolvingIntentView,
  TaskSolvingWorkerView,
} from "../types";
import { MarkdownExcerpt } from "./markdown-view";
import { PagedItems } from "./paged-items";
import { formatRuntimeV3Cost } from "./runtime-v3-format";


const { Text } = Typography;

const TERMINAL_INTENT_STATUSES = new Set([
  "yielded",
  "negative",
  "failed",
  "cancelled",
]);

function intentStatusLabel(L: Localizer, status: string): string {
  const key = `runtimeV3.taskSolving.intentStatus.${status}`;
  const label = L(key);
  return label === key ? status : label;
}

function effectLabel(L: Localizer, effectClass: string): string {
  const key = `runtimeV3.taskSolving.effect.${effectClass || "unknown"}`;
  const label = L(key);
  return label === key ? L("runtimeV3.taskSolving.effect.unknown") : label;
}

function workerStatusLabel(L: Localizer, status: string): string {
  const key = `runtimeV3.taskSolving.workerStatus.${status}`;
  const label = L(key);
  return label === key ? status : label;
}

function taskStatusTone(status: string): string {
  if (["yielded", "completed", "released", "succeeded"].includes(status)) {
    return "success";
  }
  if (["proposed", "leased", "running", "active"].includes(status)) {
    return "processing";
  }
  if (["blocked", "paused", "expired"].includes(status)) {
    return "warning";
  }
  if (["failed", "cancelled", "revoked"].includes(status)) {
    return "error";
  }
  return "default";
}

function blockingReasonLabel(L: Localizer, reason: string): string {
  if (!reason) return "";
  if (reason === "target_generation_changed") {
    return L("runtimeV3.taskSolving.blocked.generationChanged");
  }
  if (reason.startsWith("dependency_pending")) {
    return L("runtimeV3.taskSolving.blocked.dependencyPending");
  }
  if (reason.startsWith("missing_dependency")) {
    return L("runtimeV3.taskSolving.blocked.missingDependency");
  }
  return L("runtimeV3.taskSolving.blocked.generic");
}

function sourceLabel(L: Localizer, source: string): string {
  const key = `runtimeV3.taskSolving.source.${source}`;
  const label = L(key);
  return label === key ? source : label;
}

function budgetSummary(
  L: Localizer,
  costUsd: number,
  totalTokens: number,
): string {
  const parts: string[] = [];
  if (costUsd > 0) parts.push(formatRuntimeV3Cost(costUsd));
  if (totalTokens > 0) {
    parts.push(
      `${formatCount(totalTokens)} ${L("runtimeV3.run.unitTokens")}`,
    );
  }
  return parts.join(" · ");
}

export function TaskSolvingPanel({
  runId,
  summary,
}: {
  runId: string;
  summary: RuntimeV3RunSummary;
}) {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const [steerDraft, setSteerDraft] = useState("");
  const [feedback, setFeedback] = useState<{
    tone: "success" | "error";
    text: string;
  } | null>(null);
  const lastRevision = useRef(summary.revision);
  const activeRun = ["planned", "running", "paused"].includes(summary.status);
  const query = useQuery({
    queryKey: ["runtime-v3-task-board", runId],
    queryFn: () => api.runtimeV3TaskBoard(runId) as Promise<RuntimeV3TaskBoardView>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: activeRun ? 2500 : false,
    refetchIntervalInBackground: true,
  });
  useEffect(() => {
    setSteerDraft("");
    setFeedback(null);
    lastRevision.current = summary.revision;
  }, [runId]);
  useEffect(() => {
    if (lastRevision.current === summary.revision) return;
    lastRevision.current = summary.revision;
    void queryClient.invalidateQueries({
      queryKey: ["runtime-v3-task-board", runId],
    });
  }, [queryClient, runId, summary.revision]);
  const steer = useMutation({
    mutationFn: (message: string) =>
      api.steerRuntimeV3TaskBoard(runId, {
        message,
        scope: "run",
      }),
    onSuccess: async () => {
      setSteerDraft("");
      setFeedback({
        tone: "success",
        text: L("runtimeV3.taskSolving.steerSuccess"),
      });
      await queryClient.invalidateQueries({
        queryKey: ["runtime-v3-task-board", runId],
      });
    },
    onError: (error) => {
      setFeedback({
        tone: "error",
        text: `${L("runtimeV3.taskSolving.actionFailed")}: ${(error as Error).message}`,
      });
    },
  });
  const cancelIntent = useMutation({
    mutationFn: (intentId: string) =>
      api.cancelRuntimeV3TaskIntent(runId, intentId, {
        reason: "operator_request",
      }),
    onSuccess: async () => {
      setFeedback(null);
      await queryClient.invalidateQueries({
        queryKey: ["runtime-v3-task-board", runId],
      });
    },
    onError: (error) => {
      setFeedback({
        tone: "error",
        text: `${L("runtimeV3.taskSolving.actionFailed")}: ${(error as Error).message}`,
      });
    },
  });
  const data = query.data;
  const intents = data?.intents || [];
  const workers = data?.workers || [];
  const hints = data?.hints || [];
  const overview = data?.overview;
  const metrics = data?.metrics;
  const recentHints = useMemo(() => [...hints].reverse().slice(0, 4), [hints]);
  if (!data?.enabled) return null;

  const runCost = Number(summary.estimated_cost_usd || 0);
  const runTokens =
    Number(summary.prompt_tokens || 0)
    + Number(summary.completion_tokens || 0);
  const cacheRate = Number(summary.cache_hit_rate);
  const reservedCost = Number(metrics?.reserved_cost_usd || 0);
  const reconciledCost = workers.reduce(
    (total, worker) => total + Number(worker.reconciled_usage?.cost_usd || 0),
    0,
  );
  const pendingReconciliations = Number(
    metrics?.unreconciled_reservation_count || 0,
  );
  const activeGoal = (data.goals || []).find((goal) => goal.status === "active");
  const generations = data.target_generations || [];
  const blockingReasons = overview?.blocking_reasons || [];

  const renderIntent = (intent: TaskSolvingIntentView) => {
    const budget = budgetSummary(
      L,
      Number(intent.reserved_budget?.cost_usd || 0),
      Number(intent.reserved_budget?.total_tokens || 0),
    );
    return (
      <article className="task-solving-row" key={intent.intent_id}>
        <div className="task-solving-row-main">
          <div className="task-solving-row-head">
            <Text strong className="task-solving-row-title">{intent.title}</Text>
            <Space size={6} wrap>
              <Tag color={taskStatusTone(intent.status)}>
                {intentStatusLabel(L, intent.status)}
              </Tag>
              <Tag>{effectLabel(L, intent.effect_class)}</Tag>
            </Space>
          </div>
          <MarkdownExcerpt markdown={intent.hypothesis} collapsible />
          <div className="task-solving-row-meta">
            {intent.current_worker_slot > 0 ? (
              <span>
                {L("runtimeV3.taskSolving.worker", {
                  slot: intent.current_worker_slot,
                })}
              </span>
            ) : null}
            {intent.max_attempts > 0 ? (
              <span>
                {L("runtimeV3.taskSolving.attempt", {
                  current: intent.attempts,
                  total: intent.max_attempts,
                })}
              </span>
            ) : null}
            <span>
              {L("runtimeV3.taskSolving.priority", {
                value: intent.priority,
              })}
            </span>
            {intent.depends_on_count > 0 ? (
              <span>
                {L("runtimeV3.taskSolving.dependencies", {
                  value: intent.depends_on_count,
                })}
              </span>
            ) : null}
            {budget ? (
              <span>
                {L("runtimeV3.taskSolving.budgetReserved")} {budget}
              </span>
            ) : null}
          </div>
          {intent.blocked_reason ? (
            <Tag color="warning">
              {blockingReasonLabel(L, intent.blocked_reason)}
            </Tag>
          ) : null}
        </div>
        {!TERMINAL_INTENT_STATUSES.has(intent.status) ? (
          <Popconfirm
            title={L("runtimeV3.taskSolving.cancelDirectionConfirm")}
            okText={L("runtimeV3.taskSolving.cancelDirectionOk")}
            cancelText={L("runtimeV3.taskSolving.cancelDirectionDismiss")}
            onConfirm={() => cancelIntent.mutate(intent.intent_id)}
          >
            <Button
              danger
              size="small"
              icon={<StopOutlined />}
              loading={cancelIntent.isPending}
            >
              {L("runtimeV3.taskSolving.cancelDirection")}
            </Button>
          </Popconfirm>
        ) : null}
      </article>
    );
  };

  const renderWorker = (worker: TaskSolvingWorkerView) => {
    const reserved = budgetSummary(
      L,
      Number(worker.reserved_budget?.cost_usd || 0),
      Number(worker.reserved_budget?.total_tokens || 0),
    );
    const settled = budgetSummary(
      L,
      Number(worker.reconciled_usage?.cost_usd || 0),
      Number(worker.reconciled_usage?.total_tokens || 0),
    );
    return (
      <article className="task-solving-row" key={`${worker.slot}-${worker.intent_id}`}>
        <div className="task-solving-row-main">
          <div className="task-solving-row-head">
            <Text strong className="task-solving-row-title">
              {L("runtimeV3.taskSolving.worker", { slot: worker.slot })}
            </Text>
            <Tag color={taskStatusTone(worker.status)}>
              {workerStatusLabel(L, worker.status)}
            </Tag>
          </div>
          {worker.intent_title ? (
            <Text>{worker.intent_title}</Text>
          ) : null}
          <div className="task-solving-row-meta">
            {worker.effect_class ? <span>{effectLabel(L, worker.effect_class)}</span> : null}
            {worker.attempt > 0 ? (
              <span>
                {L("runtimeV3.taskSolving.attemptSingle", {
                  current: worker.attempt,
                })}
              </span>
            ) : null}
            <span>
              {L("runtimeV3.taskSolving.calls", {
                models: formatCount(worker.model_calls),
                tools: formatCount(worker.tool_calls),
              })}
            </span>
            {reserved ? (
              <span>
                {L("runtimeV3.taskSolving.budgetReserved")} {reserved}
              </span>
            ) : null}
            {settled ? (
              <span>
                {L("runtimeV3.taskSolving.budgetReconciled")} {settled}
              </span>
            ) : null}
          </div>
          <div className="task-solving-worker-times">
            {worker.heartbeat_at ? (
              <span>
                {L("runtimeV3.taskSolving.heartbeat", {
                  time: formatTimestamp(worker.heartbeat_at),
                })}
              </span>
            ) : null}
            {worker.expires_at ? (
              <span>
                {L("runtimeV3.taskSolving.expires", {
                  time: formatTimestamp(worker.expires_at),
                })}
              </span>
            ) : null}
          </div>
          {worker.last_summary ? (
            <div className="task-solving-worker-output">
              <Text type="secondary">{L("runtimeV3.taskSolving.lastOutput")}</Text>
              <MarkdownExcerpt markdown={worker.last_summary} collapsible />
            </div>
          ) : null}
          {worker.unresolved_questions.length ? (
            <div className="task-solving-unresolved">
              <Text type="secondary">{L("runtimeV3.taskSolving.unresolved")}</Text>
              <ul>
                {worker.unresolved_questions.map((item, index) => (
                  <li key={`${worker.slot}-unresolved-${index}`}>
                    <MarkdownExcerpt markdown={item} collapsible />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      </article>
    );
  };

  return (
    <section className="task-solving-workspace">
      <div className="task-solving-header">
        <div>
          <Text strong>{L("runtimeV3.taskSolving.title")}</Text>
          {activeGoal?.title ? (
            <div className="task-solving-goal">
              <MarkdownExcerpt markdown={activeGoal.title} />
            </div>
          ) : null}
        </div>
        <Space size={6} wrap>
          {generations.length ? (
            <Tag color="blue">
              {L("runtimeV3.taskSolving.targetGeneration", {
                generation: generations
                  .map((item) => item.generation)
                  .join(" / "),
              })}
            </Tag>
          ) : null}
          {blockingReasons.map((reason) => (
            <Tag color="warning" key={reason}>
              {blockingReasonLabel(L, reason)}
            </Tag>
          ))}
        </Space>
      </div>

      <div className="task-solving-kpi-strip">
        <div>
          <span>{L("runtimeV3.taskSolving.overviewGoals")}</span>
          <strong>{formatCount(overview?.goal_count || 0)}</strong>
        </div>
        <div>
          <span>{L("runtimeV3.taskSolving.overviewFacts")}</span>
          <strong>{formatCount(overview?.fact_count || 0)}</strong>
        </div>
        <div>
          <span>{L("runtimeV3.taskSolving.overviewDirections")}</span>
          <strong>{formatCount(overview?.intent_count || 0)}</strong>
        </div>
        <div>
          <span>{L("runtimeV3.taskSolving.overviewActive")}</span>
          <strong>{formatCount(overview?.active_worker_count || 0)}</strong>
        </div>
      </div>

      <div className="task-solving-guidance">
        <div className="task-solving-guidance-row">
          <Text strong>{L("runtimeV3.taskSolving.guidanceTitle")}</Text>
          <Input.TextArea
            value={steerDraft}
            onChange={(event) => setSteerDraft(event.target.value)}
            placeholder={L("runtimeV3.taskSolving.steerPlaceholder")}
            autoSize={{ minRows: 1, maxRows: 4 }}
            maxLength={4000}
            disabled={!activeRun || steer.isPending}
          />
          <Button
            type="primary"
            icon={<SendOutlined />}
            loading={steer.isPending}
            disabled={!activeRun || !steerDraft.trim()}
            onClick={() => steer.mutate(steerDraft.trim())}
          >
            {L("runtimeV3.taskSolving.steerSubmit")}
          </Button>
        </div>
        {feedback ? (
          <Text type={feedback.tone === "error" ? "danger" : "success"}>
            {feedback.text}
          </Text>
        ) : null}
        {recentHints.length ? (
          <div className="task-solving-hint-list">
            {recentHints.map((hint, index) => (
              <div className="task-solving-hint" key={`${hint.created_at}-${index}`}>
                <Tag>{sourceLabel(L, hint.source)}</Tag>
                <MarkdownExcerpt markdown={hint.message} collapsible />
              </div>
            ))}
          </div>
        ) : null}
      </div>

      <div className="task-solving-columns">
        <section className="task-solving-section">
          <div className="task-solving-section-head">
            <Text strong>{L("runtimeV3.taskSolving.directionsTitle")}</Text>
          </div>
          {intents.length ? (
            <PagedItems
              items={intents}
              pageSize={6}
              resetKey={`${runId}-directions`}
              className="task-solving-list"
              pagerClassName="product-list-pager"
              getKey={(item) => item.intent_id}
              renderItem={renderIntent}
            />
          ) : (
            <Text type="secondary">{L("runtimeV3.taskSolving.noDirections")}</Text>
          )}
        </section>

        <section className="task-solving-section">
          <div className="task-solving-section-head">
            <Text strong>{L("runtimeV3.taskSolving.executionTitle")}</Text>
          </div>
          {workers.length ? (
            <PagedItems
              items={workers}
              pageSize={4}
              resetKey={`${runId}-workers`}
              className="task-solving-list"
              pagerClassName="product-list-pager"
              getKey={(item) => `${item.slot}-${item.intent_id}`}
              renderItem={renderWorker}
            />
          ) : (
            <Text type="secondary">{L("runtimeV3.taskSolving.noExecution")}</Text>
          )}
        </section>
      </div>

      <section className="task-solving-budget">
        <div className="task-solving-section-head">
          <Text strong>{L("runtimeV3.taskSolving.budgetTitle")}</Text>
        </div>
        <div className="task-solving-budget-grid">
          <div>
            <span>{L("runtimeV3.taskSolving.budgetRunCost")}</span>
            <strong>{formatRuntimeV3Cost(runCost)}</strong>
          </div>
          <div>
            <span>{L("runtimeV3.taskSolving.budgetRunTokens")}</span>
            <strong>{formatCount(runTokens)}</strong>
          </div>
          <div>
            <span>{L("runtimeV3.taskSolving.budgetCache")}</span>
            <strong>
              {Number.isFinite(cacheRate) ? formatPercent(cacheRate) : "-"}
            </strong>
          </div>
          <div>
            <span>{L("runtimeV3.taskSolving.budgetReserved")}</span>
            <strong>{formatRuntimeV3Cost(reservedCost)}</strong>
          </div>
          <div>
            <span>{L("runtimeV3.taskSolving.budgetReconciled")}</span>
            <strong>{formatRuntimeV3Cost(reconciledCost)}</strong>
          </div>
          <div>
            <span>{L("runtimeV3.taskSolving.budgetUnreconciled")}</span>
            <strong>{formatCount(pendingReconciliations)}</strong>
          </div>
        </div>
      </section>
    </section>
  );
}

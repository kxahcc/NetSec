import {
  CheckOutlined,
  ClockCircleOutlined,
  DeleteOutlined,
  EditOutlined,
  HistoryOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  SendOutlined,
  StopOutlined,
  ThunderboltOutlined,
} from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Empty,
  Popconfirm,
  Space,
  Tag,
  Typography,
} from "antd";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import { PagedItems } from "../../components/paged-items";
import { runtimeV3EventLabel } from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { rememberSelectedRun } from "../../product/handoff";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import type {
  AssessmentTemplateView,
  AssessmentWorkItemView,
  ProductTriggerDispatchRecord,
  ProductTriggerRuleView,
} from "../../types/product-v3";
import type { WorkspaceId } from "../../product/workspaces";
import {
  TRIGGER_STATUS_TONE,
  formatTriggerDate,
  formatTriggerInterval,
  triggerActionErrorMessage,
  triggerBlockedScopeLabel,
  triggerConditionLabel,
  triggerErrorLabel,
  triggerStatusLabel,
  triggerTargetLabel,
} from "./trigger-format";

const { Text } = Typography;

const ACTIVE_DISPATCH_STATUSES = new Set([
  "queued",
  "blocked",
  "leased",
  "running",
]);

function idempotencyKey(prefix: string): string {
  const random = globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random()}`;
  return `${prefix}:${random}`;
}

export function ProjectTriggerPanel({
  projectId,
  workItems,
  templates,
  onEditRule,
  onCreateRule,
  onChanged,
  onOpenWorkspace,
}: {
  projectId: string;
  workItems: AssessmentWorkItemView[];
  templates: AssessmentTemplateView[];
  onEditRule: (rule: ProductTriggerRuleView) => void;
  onCreateRule: () => void;
  onChanged?: () => Promise<void> | void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L, locale } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [busyKey, setBusyKey] = useState("");
  const [actionError, setActionError] = useState("");
  const rulesQuery = useQuery({
    queryKey: productQueryKeys.triggerRules(projectId),
    queryFn: () => productApi.listTriggerRules(projectId),
    enabled: Boolean(projectId),
    refetchInterval: 8000,
  });
  const dispatchesQuery = useQuery({
    queryKey: productQueryKeys.triggerDispatches(projectId),
    queryFn: () => productApi.listTriggerDispatches(projectId, { limit: 100 }),
    enabled: Boolean(projectId),
    refetchInterval: 8000,
  });
  const rules = rulesQuery.data || [];
  const dispatches = dispatchesQuery.data || [];
  const ruleById = useMemo(
    () => new Map(rules.map((rule) => [rule.rule.rule_id, rule])),
    [rules],
  );

  if (rulesQuery.isLoading || dispatchesQuery.isLoading) return null;
  if (
    !rulesQuery.isError &&
    !dispatchesQuery.isError &&
    rules.length === 0 &&
    dispatches.length === 0
  ) {
    return null;
  }

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: productQueryKeys.triggerRules(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.triggerDispatches(projectId) }),
      Promise.resolve(onChanged?.()),
    ]);
  };

  const runAction = async (
    key: string,
    action: () => Promise<void>,
    failureKey: string,
  ) => {
    setBusyKey(key);
    setActionError("");
    try {
      await action();
      await invalidate();
    } catch (caught) {
      setActionError(triggerActionErrorMessage(L, caught, failureKey));
    } finally {
      setBusyKey("");
    }
  };

  const refresh = async () => {
    await Promise.all([rulesQuery.refetch(), dispatchesQuery.refetch()]);
  };

  const enqueueRule = async (rule: ProductTriggerRuleView) => {
    await runAction(
      `enqueue:${rule.rule.rule_id}`,
      async () => {
        await productApi.enqueueTriggerRule(
          rule.rule.rule_id,
          idempotencyKey("ui-manual"),
          "operator enqueued from project overview",
        );
        message.success(L("r4.trigger.enqueueSuccess"));
      },
      "r4.trigger.enqueueFailed",
    );
  };

  const toggleRule = async (rule: ProductTriggerRuleView) => {
    const next = !rule.rule.enabled;
    await runAction(
      `toggle:${rule.rule.rule_id}`,
      async () => {
        await productApi.updateTriggerRule(rule.rule.rule_id, {
          enabled: next,
          reason: next
            ? "enabled from project overview"
            : "disabled from project overview",
        });
        message.success(
          L(next ? "r4.trigger.enableSuccess" : "r4.trigger.disableSuccess"),
        );
      },
      "r4.trigger.updateFailed",
    );
  };

  const archiveRule = async (rule: ProductTriggerRuleView) => {
    await runAction(
      `archive:${rule.rule.rule_id}`,
      async () => {
        await productApi.archiveTriggerRule(rule.rule.rule_id);
        message.success(L("r4.trigger.archivedSuccess"));
      },
      "r4.trigger.archiveFailed",
    );
  };

  const dispatchOnce = async () => {
    setBusyKey("dispatch");
    setActionError("");
    try {
      const result = await productApi.dispatchTriggerQueue(projectId, 8);
      message.success(
        L("r4.trigger.dispatchSuccess", {
          processed: result.processed,
          launched: result.launched,
          blocked: result.blocked,
        }),
      );
      await invalidate();
    } catch (caught) {
      setActionError(triggerActionErrorMessage(L, caught, "r4.trigger.dispatchFailed"));
    } finally {
      setBusyKey("");
    }
  };

  const confirmDispatch = async (dispatch: ProductTriggerDispatchRecord) => {
    await runAction(
      `confirm:${dispatch.dispatch_id}`,
      async () => {
        await productApi.confirmTriggerDispatch(dispatch.dispatch_id);
        message.success(L("r4.trigger.confirmSuccess"));
      },
      "r4.trigger.confirmFailed",
    );
  };

  const cancelDispatch = async (dispatch: ProductTriggerDispatchRecord) => {
    setBusyKey(`cancel:${dispatch.dispatch_id}`);
    setActionError("");
    try {
      const cancelled = await productApi.cancelTriggerDispatch(
        dispatch.dispatch_id,
        "operator cancelled trigger dispatch from project overview",
      );
      message.success(
        L(
          cancelled.dispatch.status === "running"
            ? "r4.trigger.cancelRequested"
            : "r4.trigger.cancelSuccess",
        ),
      );
      await invalidate();
    } catch (caught) {
      setActionError(triggerActionErrorMessage(L, caught, "r4.trigger.cancelFailed"));
    } finally {
      setBusyKey("");
    }
  };

  const dispatchTarget = (dispatch: ProductTriggerDispatchRecord): string => {
    const parent = ruleById.get(dispatch.rule_id);
    if (parent) return triggerTargetLabel(L, parent, workItems, templates);
    if (dispatch.work_item_id) {
      return (
        workItems.find((view) => view.item.work_item_id === dispatch.work_item_id)
          ?.item.title || L("r4.trigger.targetUnavailable")
      );
    }
    if (dispatch.template_id) {
      const template = templates.find(
        (candidate) => candidate.template_id === dispatch.template_id,
      );
      return template ? L(template.title_key) : L("r4.trigger.targetUnavailable");
    }
    return L("r4.trigger.targetUnavailable");
  };

  const enabledRules = rules.filter((rule) => rule.rule.enabled).length;
  const waitingDispatches = dispatches.filter((view) =>
    ["queued", "blocked", "leased"].includes(view.dispatch.status),
  ).length;
  const runningDispatches = dispatches.filter(
    (view) => view.dispatch.status === "running",
  ).length;
  const queryError = rulesQuery.isError || dispatchesQuery.isError;

  return (
    <section className="r4-overview-block r4-trigger-panel">
      <div className="r4-block-head r4-trigger-head">
        <div className="r4-block-title">
          <ThunderboltOutlined />
          <div>
            <strong>{L("r4.trigger.title")}</strong>
            <Text type="secondary">{L("r4.trigger.hint")}</Text>
          </div>
        </div>
        <Space wrap>
          <Button icon={<PlusOutlined />} onClick={onCreateRule}>
            {L("r4.trigger.create")}
          </Button>
          <Button
            icon={<SendOutlined />}
            loading={busyKey === "dispatch"}
            onClick={() => void dispatchOnce()}
          >
            {L("r4.trigger.dispatchNow")}
          </Button>
          <Button
            icon={<ReloadOutlined />}
            loading={rulesQuery.isFetching || dispatchesQuery.isFetching}
            onClick={() => void refresh()}
          >
            {L("r4.trigger.refresh")}
          </Button>
        </Space>
      </div>

      {queryError ? (
        <Alert
          type="warning"
          showIcon
          title={L("r3.state.failedTitle")}
          action={<Button size="small" onClick={() => void refresh()}>{L("r3.common.retry")}</Button>}
        />
      ) : null}
      {actionError ? (
        <Alert
          type="error"
          showIcon
          closable
          title={actionError}
          onClose={() => setActionError("")}
        />
      ) : null}

      <div className="r4-trigger-metrics">
        <div>
          <span>{L("r4.trigger.metricRules")}</span>
          <strong>{rules.length}</strong>
        </div>
        <div>
          <span>{L("r4.trigger.metricActive")}</span>
          <strong>{enabledRules}</strong>
        </div>
        <div>
          <span>{L("r4.trigger.metricWaiting")}</span>
          <strong>{waitingDispatches}</strong>
        </div>
        <div>
          <span>{L("r4.trigger.metricRunning")}</span>
          <strong>{runningDispatches}</strong>
        </div>
      </div>

      <div className="r4-trigger-subsection">
        <div className="r4-trigger-subhead">
          <ClockCircleOutlined />
          <strong>{L("r4.trigger.rulesTitle")}</strong>
        </div>
        {rules.length ? (
          <PagedItems
            items={rules}
            pageSize={4}
            className="r4-trigger-rule-grid"
            pagerClassName="product-list-pager"
            resetKey={projectId}
            getKey={(view) => view.rule.rule_id}
            renderItem={(view) => {
              const rule = view.rule;
              const target = triggerTargetLabel(L, view, workItems, templates);
              const nextRun = formatTriggerDate(view.next_run_at, locale);
              const lastEnqueued = formatTriggerDate(view.last_enqueued_at, locale);
              const conditionDetail = rule.condition_kind === "time"
                ? formatTriggerInterval(L, rule.interval_seconds || 60)
                : rule.condition_kind === "event"
                  ? runtimeV3EventLabel(L, rule.event_type)
                  : "";
              const busy = (suffix: string) =>
                busyKey === `${suffix}:${rule.rule_id}`;
              return (
                <article className="r4-trigger-rule-card" key={rule.rule_id}>
                  <div className="r4-card-top">
                    <div>
                      <strong>{target}</strong>
                      <Text type="secondary">
                        {conditionDetail || L("r4.trigger.condition.manual")}
                      </Text>
                    </div>
                    <Space size={4} wrap>
                      <Tag color={rule.enabled ? "green" : "default"}>
                        {L(rule.enabled ? "r4.trigger.enabled" : "r4.trigger.disabled")}
                      </Tag>
                      <Tag color={rule.condition_kind === "manual" ? "default" : "blue"}>
                        {triggerConditionLabel(L, rule.condition_kind)}
                      </Tag>
                    </Space>
                  </div>
                  <div className="r4-trigger-rule-metrics">
                    <div>
                      <span>{L("r4.trigger.schedule")}</span>
                      <strong>{nextRun || L("r4.trigger.noSchedule")}</strong>
                    </div>
                    <div>
                      <span>{L("r4.trigger.lastEnqueued")}</span>
                      <strong>{lastEnqueued || L("r4.trigger.never")}</strong>
                    </div>
                    <div>
                      <span>{L("r4.trigger.runCount")}</span>
                      <strong>{L("r4.trigger.runs", {
                        total: view.run_count_total,
                        today: view.run_count_today,
                      })}</strong>
                    </div>
                  </div>
                  <div className="r4-tag-wrap">
                    <Tag>{L("r4.trigger.cooldown", { seconds: rule.cooldown_seconds })}</Tag>
                    <Tag>{L("r4.trigger.daily", { count: rule.max_runs_per_day })}</Tag>
                    <Tag>{L("r4.trigger.total", { count: rule.max_total_runs })}</Tag>
                    <Tag color={rule.budget_tokens > 0 ? "purple" : "default"}>
                      {rule.budget_tokens > 0
                        ? L("r4.trigger.budget", { count: rule.budget_tokens })
                        : L("r4.trigger.budgetUnlimited")}
                    </Tag>
                    <Tag color={rule.requires_confirmation ? "gold" : "default"}>
                      {L(rule.requires_confirmation ? "r4.trigger.confirmRequired" : "r4.trigger.confirmOptional")}
                    </Tag>
                    {view.active_dispatch_count > 0 ? (
                      <Tag color="blue">
                        {L("r4.trigger.activeDispatches", { count: view.active_dispatch_count })}
                      </Tag>
                    ) : null}
                    {view.queued_dispatch_count > 0 ? (
                      <Tag color="gold">
                        {L("r4.trigger.queuedDispatches", { count: view.queued_dispatch_count })}
                      </Tag>
                    ) : null}
                  </div>
                  <Space wrap className="r4-trigger-actions">
                    <Button
                      size="small"
                      type="primary"
                      icon={<PlayCircleOutlined />}
                      disabled={!rule.enabled || Boolean(busyKey)}
                      loading={busy("enqueue")}
                      onClick={() => void enqueueRule(view)}
                    >
                      {L("r4.trigger.enqueue")}
                    </Button>
                    <Button
                      size="small"
                      loading={busy("toggle")}
                      disabled={Boolean(busyKey)}
                      onClick={() => void toggleRule(view)}
                    >
                      {L(rule.enabled ? "r4.trigger.disable" : "r4.trigger.enable")}
                    </Button>
                    <Button size="small" icon={<EditOutlined />} onClick={() => onEditRule(view)}>
                      {L("r4.trigger.edit")}
                    </Button>
                    <Popconfirm
                      title={L("r4.trigger.archiveConfirm")}
                      okText={L("r4.trigger.archive")}
                      cancelText={L("r4.quickStart.cancel")}
                      onConfirm={() => void archiveRule(view)}
                    >
                      <Button
                        size="small"
                        danger
                        icon={<DeleteOutlined />}
                        loading={busy("archive")}
                        disabled={Boolean(busyKey)}
                      >
                        {L("r4.trigger.archive")}
                      </Button>
                    </Popconfirm>
                  </Space>
                </article>
              );
            }}
          />
        ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r4.trigger.rulesEmpty")} />}
      </div>

      <div className="r4-trigger-subsection">
        <div className="r4-trigger-subhead">
          <HistoryOutlined />
          <strong>{L("r4.trigger.queueTitle")}</strong>
        </div>
        {dispatches.length ? (
          <PagedItems
            items={dispatches}
            pageSize={6}
            className="r4-trigger-dispatch-grid"
            pagerClassName="product-list-pager"
            resetKey={projectId}
            getKey={(view) => view.dispatch.dispatch_id}
            renderItem={(view) => {
              const dispatch = view.dispatch;
              const target = dispatchTarget(dispatch);
              const reason = triggerErrorLabel(L, dispatch.error_code);
              const scope = triggerBlockedScopeLabel(L, dispatch.blocked_scope);
              const cancelRequested = dispatch.metadata.cancel_requested === true;
              const scheduled = formatTriggerDate(dispatch.scheduled_for, locale);
              const updated = formatTriggerDate(dispatch.updated_at, locale);
              const active = ACTIVE_DISPATCH_STATUSES.has(dispatch.status);
              const awaitingConfirmation =
                dispatch.status === "blocked" &&
                dispatch.error_code === "confirmation_required";
              const showBlocking = dispatch.status === "blocked" && Boolean(reason || scope);
              const showTerminalReason = ["failed", "cancelled", "expired"].includes(dispatch.status)
                && Boolean(reason);
              const busy = (suffix: string) =>
                busyKey === `${suffix}:${dispatch.dispatch_id}`;
              return (
                <article className="r4-trigger-dispatch-card" key={dispatch.dispatch_id}>
                  <div className="r4-card-top">
                    <div>
                      <strong>{target}</strong>
                      <Text type="secondary">
                        {triggerConditionLabel(L, dispatch.intent)}
                        {dispatch.intent === "event" && dispatch.metadata.event_type
                          ? ` · ${runtimeV3EventLabel(L, String(dispatch.metadata.event_type))}`
                          : ""}
                      </Text>
                    </div>
                    <Space size={4} wrap>
                      <Tag color={TRIGGER_STATUS_TONE[dispatch.status] || "default"}>
                        {triggerStatusLabel(L, dispatch.status)}
                      </Tag>
                      {cancelRequested ? (
                        <Tag color="gold">{L("r4.trigger.cancelling")}</Tag>
                      ) : null}
                    </Space>
                  </div>
                  <div className="r4-trigger-dispatch-meta">
                    <span><strong>{L("r4.trigger.scheduledFor")}</strong> {scheduled || L("r3.common.notAvailable")}</span>
                    <span><strong>{L("r4.trigger.updatedAt")}</strong> {updated || L("r3.common.notAvailable")}</span>
                  </div>
                  {showBlocking ? (
                    <div className="r4-trigger-blocked">
                      {reason ? (
                        <div>
                          <span>{L("r4.trigger.blockedCode")}</span>
                          <strong>{reason}</strong>
                        </div>
                      ) : null}
                      {scope ? (
                        <div>
                          <span>{L("r4.trigger.blockedScope")}</span>
                          <strong>{scope}</strong>
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                  {showTerminalReason ? (
                    <Text type="secondary" className="r4-trigger-terminal-reason">
                      {L("r4.trigger.reason", { value: reason })}
                    </Text>
                  ) : null}
                  <Space wrap className="r4-trigger-actions">
                    {awaitingConfirmation ? (
                      <Button
                        size="small"
                        type="primary"
                        icon={<CheckOutlined />}
                        loading={busy("confirm")}
                        disabled={Boolean(busyKey)}
                        onClick={() => void confirmDispatch(dispatch)}
                      >
                        {L("r4.trigger.confirm")}
                      </Button>
                    ) : null}
                    {active ? (
                      <Popconfirm
                        title={L("r4.trigger.cancelConfirm")}
                        okText={L("r4.trigger.cancel")}
                        cancelText={L("r4.quickStart.cancel")}
                        onConfirm={() => void cancelDispatch(dispatch)}
                      >
                        <Button
                          size="small"
                          danger
                          icon={<StopOutlined />}
                          loading={busy("cancel")}
                          disabled={Boolean(busyKey) || cancelRequested}
                        >
                          {L("r4.trigger.cancel")}
                        </Button>
                      </Popconfirm>
                    ) : null}
                    {dispatch.run_id ? (
                      <Button
                        size="small"
                        icon={<PlayCircleOutlined />}
                        onClick={() => {
                          rememberSelectedRun(dispatch.run_id);
                          onOpenWorkspace?.("project_tasks");
                        }}
                      >
                        {L("r4.trigger.openRun")}
                      </Button>
                    ) : null}
                  </Space>
                </article>
              );
            }}
          />
        ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r4.trigger.queueEmpty")} />}
      </div>
    </section>
  );
}

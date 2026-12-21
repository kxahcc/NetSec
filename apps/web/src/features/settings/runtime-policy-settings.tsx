import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Alert,
  App,
  Button,
  Form,
  InputNumber,
  Skeleton,
  Space,
  Switch,
  Tag,
} from "antd";

import { api } from "../../api";
import { Badge, Panel } from "../../components/ui";
import { formatCount } from "../../product/number-format";
import { netsecQueryKeys } from "../../product/query-keys";
import { formatTimestamp } from "../../product/time-format";
import type {
  RuntimeNotificationInbox,
  RuntimePolicyView,
} from "../../types";
import { SettingsFormGrid } from "./SettingsFormGrid";
import {
  RuntimePolicyAudit,
  RuntimePolicyNotifications,
} from "./runtime-policy-notifications";
import type { L10n } from "./settings-types";


type RuntimePolicyForm = {
  maxActiveGlobal: number;
  maxActiveProject: number;
  maxDispatchesPerDay: number;
  maxActiveDispatches: number;
  maxTriggerTokensPerDay: number;
  notificationsEnabled: boolean;
  notificationRetention: number;
};

function formValues(view: RuntimePolicyView): RuntimePolicyForm {
  return {
    maxActiveGlobal: view.policy.admission.max_active_runs_global,
    maxActiveProject: view.policy.admission.max_active_runs_per_project,
    maxDispatchesPerDay: view.policy.triggers.max_dispatches_per_day_global,
    maxActiveDispatches: view.policy.triggers.max_active_dispatches_global,
    maxTriggerTokensPerDay: view.policy.triggers.max_tokens_per_day_global,
    notificationsEnabled: view.policy.notifications.enabled,
    notificationRetention: view.policy.notifications.retention_limit,
  };
}

function sourceLabel(L: L10n, source: string): string {
  const key = `r4.policy.source.${source}`;
  const translated = L(key);
  return translated === key ? source : translated;
}

function applyModeLabel(L: L10n, section: string): string {
  const key = `r4.policy.applyMode.${section}`;
  const translated = L(key);
  return translated === key ? section : translated;
}

function actorLabel(L: L10n, actor: string): string {
  const key = `settings.contract.actor.${actor}`;
  const translated = L(key);
  return translated === key ? actor : translated;
}

function policyErrorText(
  error: unknown,
  L: L10n,
  action: "load" | "save" | "other" = "other",
): string {
  const message = error instanceof Error ? error.message : String(error || "");
  if (/runtime policy changed|reload before saving/i.test(message)) {
    return L("r4.policy.error.stale");
  }
  if (/failed to fetch|networkerror|load failed/i.test(message)) {
    return L("r4.policy.networkError");
  }
  const fallback = action === "save"
    ? L("r4.policy.saveFailed")
    : action === "load"
      ? L("r4.policy.loadFailedDetail")
      : L("r4.policy.actionFailed");
  const status = message.match(/HTTP\s+\d+/i)?.[0];
  return status ? `${fallback} (${status})` : fallback;
}

function PolicyContract({
  L,
  view,
  section,
}: {
  L: L10n;
  view: RuntimePolicyView;
  section: "admission" | "triggers" | "notifications";
}) {
  return (
    <div className="runtime-policy-contract">
      <span>
        <strong>{L("r4.policy.source")}:</strong>{" "}
        {sourceLabel(L, view.sources[section] || view.source)}
      </span>
      <span>
        <strong>{L("r4.policy.consumer")}:</strong>{" "}
        <code>{view.consumers[section] || "-"}</code>
      </span>
      <span>
        <strong>{L("r4.policy.applyMode")}:</strong>{" "}
        {applyModeLabel(L, section)}
      </span>
    </div>
  );
}

function MetricTile({
  label,
  value,
  hint,
}: {
  label: string;
  value: string | number;
  hint?: string;
}) {
  return (
    <div className="runtime-policy-metric">
      <small>{label}</small>
      <strong>{value}</strong>
      {hint ? <span>{hint}</span> : null}
    </div>
  );
}

export function RuntimePolicySettings({
  L,
}: {
  L: L10n;
}) {
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const globalKeys = netsecQueryKeys.global;
  const [form] = Form.useForm<RuntimePolicyForm>();
  const lastRevision = useRef<number | null>(null);
  const [busyNotificationId, setBusyNotificationId] = useState("");

  const policyQuery = useQuery({
    queryKey: globalKeys.runtimePolicy,
    queryFn: () => api.runtimePolicy() as Promise<RuntimePolicyView>,
    refetchInterval: 30_000,
  });
  const view = policyQuery.data ?? null;
  const notificationQuery = useQuery({
    queryKey: globalKeys.runtimeNotifications,
    queryFn: () =>
      api.runtimeNotifications({ limit: 50 }) as Promise<RuntimeNotificationInbox>,
    enabled: Boolean(view),
    refetchInterval: 30_000,
  });

  useEffect(() => {
    if (!view || view.revision === lastRevision.current) return;
    lastRevision.current = view.revision;
    form.setFieldsValue(formValues(view));
  }, [form, view]);

  const saveMutation = useMutation({
    mutationFn: (values: RuntimePolicyForm) =>
      api.updateRuntimePolicy({
        admission: {
          max_active_runs_global: Number(values.maxActiveGlobal),
          max_active_runs_per_project: Number(values.maxActiveProject),
          max_active_runs_per_session: 1,
        },
        triggers: {
          max_dispatches_per_day_global: Number(values.maxDispatchesPerDay),
          max_active_dispatches_global: Number(values.maxActiveDispatches),
          max_tokens_per_day_global: Number(values.maxTriggerTokensPerDay),
        },
        notifications: {
          enabled: Boolean(values.notificationsEnabled),
          retention_limit: Number(values.notificationRetention),
        },
        expected_revision: view?.revision,
        actor_id: "operator",
        reason: L("r4.policy.audit.saveReason"),
      }) as Promise<RuntimePolicyView>,
    onSuccess: async (saved) => {
      queryClient.setQueryData(globalKeys.runtimePolicy, saved);
      await queryClient.invalidateQueries({
        queryKey: globalKeys.runtimeNotifications,
      });
      message.success(L("r4.policy.saved"));
    },
    onError: (error) => {
      message.error(policyErrorText(error, L, "save"));
    },
  });

  const markReadMutation = useMutation({
    mutationFn: (notificationId: string) =>
      api.markRuntimeNotificationRead(notificationId),
    onMutate: (notificationId) => setBusyNotificationId(notificationId),
    onSettled: () => setBusyNotificationId(""),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: globalKeys.runtimeNotifications }),
        queryClient.invalidateQueries({ queryKey: globalKeys.runtimePolicy }),
      ]);
    },
    onError: (error) => message.error(policyErrorText(error, L)),
  });

  const markAllMutation = useMutation({
    mutationFn: () => api.markAllRuntimeNotificationsRead(),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: globalKeys.runtimeNotifications }),
        queryClient.invalidateQueries({ queryKey: globalKeys.runtimePolicy }),
      ]);
    },
    onError: (error) => message.error(policyErrorText(error, L)),
  });

  if (policyQuery.isError && !view) {
    return (
      <Panel
        id="settings-runtime-policy"
        title={L("r4.policy.panelTitle")}
        eyebrow={L("r4.policy.eyebrow")}
        span="span-12"
      >
        <Alert
          type="error"
          showIcon
          message={L("r4.policy.loadFailed")}
          description={
            policyErrorText(policyQuery.error, L, "load")
          }
          action={
            <Button onClick={() => void policyQuery.refetch()}>
              {L("r4.policy.reload")}
            </Button>
          }
        />
      </Panel>
    );
  }

  if (!view) {
    return (
      <Panel
        id="settings-runtime-policy"
        title={L("r4.policy.panelTitle")}
        eyebrow={L("r4.policy.eyebrow")}
        span="span-12"
      >
        <Skeleton active paragraph={{ rows: 8 }} />
      </Panel>
    );
  }

  const admission = view.live?.admission;
  const triggers = view.live?.triggers;
  const admissionModeKey = `r4.policy.admission.resourceMode.${admission?.resource_mode || "unavailable"}`;
  const admissionMode = L(admissionModeKey);

  return (
    <Panel
      id="settings-runtime-policy"
      title={L("r4.policy.panelTitle")}
      eyebrow={L("r4.policy.eyebrow")}
      span="span-12"
    >
      <Form
        form={form}
        layout="vertical"
        size="large"
        className="settings-antd-form"
        onFinish={(values) => saveMutation.mutate(values)}
      >
        <div className="runtime-policy-stack">
          <div className="runtime-policy-intro">
            <div>
              <p className="muted">{L("r4.policy.description")}</p>
              <Space wrap>
                <Badge tone="ok">
                  {L("r4.policy.revision")} #{view.revision}
                </Badge>
                <Badge tone="neutral">
                  {sourceLabel(L, view.source)}
                </Badge>
              </Space>
            </div>
            <Button
              onClick={() => void policyQuery.refetch()}
              loading={policyQuery.isFetching}
            >
              {L("r4.policy.reload")}
            </Button>
          </div>

          <div className="runtime-policy-meta-grid">
            <div className="runtime-policy-meta">
              <small>{L("r4.policy.revision")}</small>
              <strong>#{view.revision}</strong>
            </div>
            <div className="runtime-policy-meta">
              <small>{L("r4.policy.source")}</small>
              <strong>{sourceLabel(L, view.source)}</strong>
            </div>
            <div className="runtime-policy-meta">
              <small>{L("r4.policy.updatedBy")}</small>
              <strong>{actorLabel(L, view.updated_by)}</strong>
            </div>
            <div className="runtime-policy-meta">
              <small>{L("r4.policy.updatedAt")}</small>
              <strong>
                {view.source === "runtime_defaults" && view.revision === 0
                  ? L("r4.policy.updatedAtUnset")
                  : formatTimestamp(view.updated_at)}
              </strong>
            </div>
          </div>

          <section className="runtime-policy-card">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{L("r4.policy.admission.eyebrow")}</p>
                <h3>{L("r4.policy.admission.title")}</h3>
                <p className="muted">{L("r4.policy.admission.description")}</p>
              </div>
            </div>
            <PolicyContract L={L} view={view} section="admission" />
            <SettingsFormGrid>
              <Form.Item
                name="maxActiveGlobal"
                label={L("r4.policy.admission.maxGlobal")}
                extra={L("r4.policy.admission.maxGlobalHint")}
                rules={[{ required: true, message: L("r4.policy.required") }]}
              >
                <InputNumber min={0} precision={0} style={{ width: "100%" }} />
              </Form.Item>
              <Form.Item
                name="maxActiveProject"
                label={L("r4.policy.admission.maxProject")}
                extra={L("r4.policy.admission.maxProjectHint")}
                rules={[{ required: true, message: L("r4.policy.required") }]}
              >
                <InputNumber min={0} precision={0} style={{ width: "100%" }} />
              </Form.Item>
              <Form.Item
                className="span-field"
                label={L("r4.policy.admission.maxSession")}
                extra={L("r4.policy.admission.maxSessionHint")}
              >
                <InputNumber value={1} disabled style={{ width: "100%" }} />
              </Form.Item>
            </SettingsFormGrid>
            <div className="runtime-policy-live-grid">
              <MetricTile
                label={L("r4.policy.admission.active")}
                value={admission?.active_global ?? "-"}
              />
              <MetricTile
                label={L("r4.policy.admission.remaining")}
                value={admission?.remaining_run_slots ?? "-"}
              />
              <MetricTile
                label={L("r4.policy.admission.resourceMode")}
                value={admissionMode}
              />
              <MetricTile
                label={L("r4.policy.admission.reservedCpu")}
                value={admission?.reserved?.cpu_cores ?? "-"}
              />
              <MetricTile
                label={L("r4.policy.admission.reservedMemory")}
                value={
                  admission?.reserved?.memory_mb === undefined
                    ? "-"
                    : `${formatCount(admission.reserved.memory_mb)} MB`
                }
              />
              <MetricTile
                label={L("r4.policy.admission.reservedWorkspace")}
                value={
                  admission?.reserved?.workspace_mb === undefined
                    ? "-"
                    : `${formatCount(admission.reserved.workspace_mb)} MB`
                }
              />
            </div>
          </section>

          <section className="runtime-policy-card">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{L("r4.policy.triggers.eyebrow")}</p>
                <h3>{L("r4.policy.triggers.title")}</h3>
                <p className="muted">{L("r4.policy.triggers.description")}</p>
              </div>
            </div>
            <PolicyContract L={L} view={view} section="triggers" />
            <SettingsFormGrid>
              <Form.Item
                name="maxDispatchesPerDay"
                label={L("r4.policy.triggers.daily")}
                extra={L("r4.policy.triggers.dailyHint")}
                rules={[{ required: true, message: L("r4.policy.required") }]}
              >
                <InputNumber min={0} precision={0} style={{ width: "100%" }} />
              </Form.Item>
              <Form.Item
                name="maxActiveDispatches"
                label={L("r4.policy.triggers.active")}
                extra={L("r4.policy.triggers.activeHint")}
                rules={[{ required: true, message: L("r4.policy.required") }]}
              >
                <InputNumber min={0} precision={0} style={{ width: "100%" }} />
              </Form.Item>
              <Form.Item
                className="span-field"
                name="maxTriggerTokensPerDay"
                label={L("r4.policy.triggers.tokens")}
                extra={L("r4.policy.triggers.tokensHint")}
                rules={[{ required: true, message: L("r4.policy.required") }]}
              >
                <InputNumber min={0} precision={0} style={{ width: "100%" }} />
              </Form.Item>
            </SettingsFormGrid>
            <Alert
              type="info"
              showIcon
              message={L("r4.policy.triggers.perRuleNotice")}
            />
            <div className="runtime-policy-live-grid">
              <MetricTile
                label={L("r4.policy.triggers.today")}
                value={triggers?.dispatches_today ?? "-"}
                hint={triggers?.day}
              />
              <MetricTile
                label={L("r4.policy.triggers.activeNow")}
                value={triggers?.active_dispatches ?? "-"}
              />
              <MetricTile
                label={L("r4.policy.triggers.tokensToday")}
                value={
                  triggers?.tokens_today === undefined
                    ? "-"
                    : formatCount(triggers.tokens_today)
                }
              />
            </div>
          </section>

          <section className="runtime-policy-card">
            <div className="settings-section-head">
              <div>
                <p className="eyebrow">{L("r4.policy.notifications.eyebrow")}</p>
                <h3>{L("r4.policy.notifications.title")}</h3>
                <p className="muted">{L("r4.policy.notifications.description")}</p>
              </div>
            </div>
            <PolicyContract L={L} view={view} section="notifications" />
            <SettingsFormGrid>
              <Form.Item
                name="notificationsEnabled"
                label={L("r4.policy.notifications.enabled")}
                extra={L("r4.policy.notifications.enabledHint")}
                valuePropName="checked"
              >
                <Switch />
              </Form.Item>
              <Form.Item
                name="notificationRetention"
                label={L("r4.policy.notifications.retention")}
                extra={L("r4.policy.notifications.retentionHint")}
                rules={[{ required: true, message: L("r4.policy.required") }]}
              >
                <InputNumber min={1} precision={0} style={{ width: "100%" }} />
              </Form.Item>
            </SettingsFormGrid>
          </section>

          <Space className="settings-form-actions" wrap>
            <Button
              type="primary"
              htmlType="submit"
              loading={saveMutation.isPending}
            >
              {L("r4.policy.save")}
            </Button>
            <Tag>{L("r4.policy.revision")} #{view.revision}</Tag>
          </Space>

          <RuntimePolicyNotifications
            L={L}
            inbox={notificationQuery.data ?? null}
            loading={notificationQuery.isFetching}
            busyNotificationId={busyNotificationId}
            markingAll={markAllMutation.isPending}
            onRefresh={() =>
              void queryClient.invalidateQueries({
                queryKey: globalKeys.runtimeNotifications,
              })
            }
            onMarkRead={(notificationId) =>
              markReadMutation.mutate(notificationId)
            }
            onMarkAllRead={() => markAllMutation.mutate()}
          />
          <RuntimePolicyAudit L={L} view={view} />
        </div>
      </Form>
    </Panel>
  );
}

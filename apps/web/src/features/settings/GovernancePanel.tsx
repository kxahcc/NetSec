import { useState } from "react";
import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { PlusOutlined, DeleteOutlined, ReloadOutlined } from "@ant-design/icons";
import { CredentialProvidersPanel } from "./CredentialProvidersPanel";
import { Alert, AutoComplete, Button, Form, Input, Modal, Popconfirm, Select, Space, Tag } from "antd";

import { api } from "../../api";
import type { RunAction } from "../tasks/task-center-support";

type GovernancePanelProps = {
  L: (key: string, params?: Record<string, string | number>) => string;
  runAction: RunAction;
};

/**
 * Hook actions, schedule actions and notification channels are machine values
 * stored in the governance store.  The console renders the localized label and
 * keeps the raw value as the option value / element title so scripts and API
 * callers keep their exact contract.
 */
const HOOK_ACTIONS = ["notify", "pause", "auto_approve", "script"] as const;
const SCHEDULE_ACTIONS = ["rescan", "report", "custom"] as const;
const NOTIFICATION_CHANNELS = ["desktop", "webhook", "email"] as const;
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const EVENT_ID_SUFFIX = /\s*\(evt_[0-9a-f]+\)\s*$/i;

/**
 * Outbox messages carry the internal event id in parentheses; the console
 * shows the readable part and keeps the raw message in the element title.
 */
function compactMessage(value: string): string {
  const text = String(value || "").trim();
  const stripped = text.replace(EVENT_ID_SUFFIX, "");
  return stripped.length > 90 ? `${stripped.slice(0, 90)}…` : stripped;
}

function governanceOptionLabel(
  prefix: "hookAction" | "scheduleAction" | "channel",
  value: string,
  L: (key: string, params?: Record<string, string | number>) => string,
): string {
  const key = `governance.${prefix}.${value}`;
  const label = L(key);
  return label && label !== key ? label : value;
}

/** Section header matching the settings domain pattern (h3 + one-line purpose). */
function SectionHeader({ title, subtitle, action }: { title: string; subtitle: string; action?: ReactNode }) {
  return (
    <div className="settings-section-head">
      <div>
        <h3>{title}</h3>
        <p className="muted">{subtitle}</p>
      </div>
      {action ? <Space wrap>{action}</Space> : null}
    </div>
  );
}

export function GovernancePanel({ L, runAction }: GovernancePanelProps) {
  const [hookFormInstance] = Form.useForm();
  const [scheduleFormInstance] = Form.useForm();
  const [ruleFormInstance] = Form.useForm();
  const [secretFormInstance] = Form.useForm();
  const [dialog, setDialog] = useState<"" | "hook" | "schedule" | "rule" | "secret">("");
  const [saving, setSaving] = useState(false);
  const [discovery, setDiscovery] = useState<{ endpoints?: { base_url: string; models: string[] }[] } | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const hooksQuery = useQuery({ queryKey: ["governance", "hooks"], queryFn: api.hooks });
  const schedulesQuery = useQuery({ queryKey: ["governance", "schedules"], queryFn: api.schedules });
  const notifyQuery = useQuery({ queryKey: ["governance", "notifications"], queryFn: api.notificationRules });
  const outboxQuery = useQuery({ queryKey: ["governance", "outbox"], queryFn: api.notificationOutbox });
  const secretsQuery = useQuery({ queryKey: ["governance", "secrets"], queryFn: api.secrets });
  const auditQuery = useQuery({ queryKey: ["governance", "configAudit"], queryFn: api.configAudit });

  const flash = (text: string) => {
    setError("");
    setMessage(text);
    window.setTimeout(() => setMessage(""), 4000);
  };

  const closeDialog = () => setDialog("");

  const openDialog = (kind: "hook" | "schedule" | "rule" | "secret") => {
    if (kind === "hook") hookFormInstance.setFieldsValue({ hook_id: "", event_patterns: "agent_runtime.", actions: "notify" });
    if (kind === "schedule") scheduleFormInstance.setFieldsValue({ schedule_id: "", cron: "0 3 * * 0", action: "rescan" });
    if (kind === "rule")
      ruleFormInstance.setFieldsValue({
        rule_id: "",
        event_types: "agent_runtime.worker_reported:failed",
        channel: "desktop",
        webhook_url: "",
      });
    if (kind === "secret") secretFormInstance.setFieldsValue({ name: "", value: "" });
    setDialog(kind);
  };

  /** Run a mutation with a busy flag so the modal footer shows progress. */
  const guarded = async (label: string, work: () => Promise<void>): Promise<void> => {
    setSaving(true);
    try {
      await runAction(work, label);
    } finally {
      setSaving(false);
    }
  };

  const submitHook = (values: { hook_id: string; event_patterns: string; actions: string }) =>
    guarded(L("governance.saveHook"), async () => {
      await api.upsertHook(values.hook_id.trim(), {
        event_patterns: values.event_patterns.split(",").map((item) => item.trim()).filter(Boolean),
        actions: [values.actions],
      });
      await hooksQuery.refetch();
      flash(L("governance.hookSaved"));
      closeDialog();
    });

  const submitSchedule = (values: { schedule_id: string; cron: string; action: string }) =>
    guarded(L("governance.saveSchedule"), async () => {
      await api.upsertSchedule(values.schedule_id.trim(), { cron: values.cron.trim(), action: values.action });
      await schedulesQuery.refetch();
      flash(L("governance.scheduleSaved"));
      closeDialog();
    });

  const submitRule = (values: { rule_id: string; event_types: string; channel: string; webhook_url?: string }) =>
    guarded(L("governance.saveRule"), async () => {
      await api.upsertNotificationRule(values.rule_id.trim(), {
        event_types: values.event_types.split(",").map((item) => item.trim()).filter(Boolean),
        channel: values.channel,
        webhook_url: values.webhook_url || "",
      });
      await notifyQuery.refetch();
      flash(L("governance.ruleSaved"));
      closeDialog();
    });

  const submitSecret = (values: { name: string; value: string }) =>
    guarded(L("governance.saveSecret"), async () => {
      await api.upsertSecret(values.name.trim(), values.value);
      await secretsQuery.refetch();
      flash(L("governance.secretSaved"));
      closeDialog();
    });

  const discoverModels = () =>
    guarded(L("governance.discoverEndpoints"), async () => {
      const result = (await api.modelDiscovery()) as { endpoints?: { base_url: string; models: string[] }[] };
      setDiscovery(result);
    });

  const deleteHook = (hookId: string) =>
    guarded(L("governance.deleteHook"), async () => {
      await api.deleteHook(hookId);
      await hooksQuery.refetch();
      flash(L("governance.hookDeleted", { name: hookId }));
    });

  const deleteSchedule = (scheduleId: string) =>
    guarded(L("governance.deleteSchedule"), async () => {
      await api.deleteSchedule(scheduleId);
      await schedulesQuery.refetch();
      flash(L("governance.scheduleDeleted", { name: scheduleId }));
    });

  const deleteRule = (ruleId: string) =>
    guarded(L("governance.deleteRule"), async () => {
      await api.deleteNotificationRule(ruleId);
      await notifyQuery.refetch();
      flash(L("governance.ruleDeleted", { name: ruleId }));
    });

  const deleteSecret = (name: string) =>
    guarded(L("governance.deleteSecret"), async () => {
      await api.deleteSecret(name);
      await secretsQuery.refetch();
      flash(L("governance.secretDeleted", { name }));
    });

  const checkSchedules = () =>
    guarded(L("governance.checkNow"), async () => {
      await api.checkSchedules();
      flash(L("governance.scheduleCheckDone"));
    });

  const rotateSecrets = () =>
    guarded(L("governance.rotateKey"), async () => {
      await api.rotateSecrets();
      flash(L("governance.secretsRotated"));
    });

  const runRetention = (dryRun: boolean) =>
    guarded(dryRun ? L("governance.retentionDryRun") : L("governance.runRetention"), async () => {
      await api.runRetention(dryRun);
      flash(dryRun ? L("governance.retentionDryRunDone") : L("governance.retentionCleaned"));
    });

  const rollbackConfig = (snapshotId: string) =>
    guarded(L("governance.rollback"), async () => {
      await api.rollbackConfig(snapshotId);
      flash(L("governance.configRolledBack"));
    });

  const hooks = (hooksQuery.data as { hooks?: { hook_id: string; event_patterns: string[]; actions: string[] }[] } | undefined)?.hooks;
  const schedules = (schedulesQuery.data as { schedules?: { schedule_id: string; cron: string; action: string }[] } | undefined)?.schedules;
  const rules = (notifyQuery.data as { rules?: { rule_id: string; event_types: string[]; channel: string }[] } | undefined)?.rules;
  const outbox = (outboxQuery.data as { notifications?: { event_type: string; channel: string; message: string }[] } | undefined)?.notifications;
  const secrets = (secretsQuery.data as { secrets?: string[] } | undefined)?.secrets;
  const credentialSpecs =
    (secretsQuery.data as { specs?: { name: string; label: string; required: boolean }[] } | undefined)?.specs || [];
  const snapshots = (auditQuery.data as { snapshots?: { snapshot_id: string; path: string }[] } | undefined)?.snapshots;

  return (
    <div className="settings-governance">
      {message ? <Alert type="success" message={message} showIcon closable style={{ marginBottom: 12 }} /> : null}
      {error ? <Alert type="error" message={error} showIcon closable style={{ marginBottom: 12 }} /> : null}

      <Space orientation="vertical" style={{ width: "100%" }} size="large">
        <section className="settings-domain-section">
          <SectionHeader
            title={L("generated.hooksTitle")}
            subtitle={L("governance.subtitle.hooks")}
            action={
              <Button type="primary" icon={<PlusOutlined />} onClick={() => openDialog("hook")}>
                {L("governance.addHook")}
              </Button>
            }
          />
          <div className="table-shell compact-table">
            <table>
              <thead><tr><th>{L("governance.id")}</th><th>{L("governance.patterns")}</th><th>{L("governance.actions")}</th><th /></tr></thead>
              <tbody>
                {!hooks?.length ? <tr><td colSpan={4} className="muted">{L("governance.empty.hooksCta")}</td></tr> : null}
                {hooks?.map((hook) => (
                  <tr key={hook.hook_id}>
                    <td>{hook.hook_id}</td>
                    <td>{hook.event_patterns.join(", ")}</td>
                    <td title={hook.actions.join(", ")}>
                      {hook.actions.map((action) => governanceOptionLabel("hookAction", action, L)).join(", ")}
                    </td>
                    <td className="governance-row-action">
                      <Popconfirm
                        title={L("governance.confirmDelete", { name: hook.hook_id })}
                        okText={L("governance.delete")}
                        cancelText={L("common.cancel")}
                        onConfirm={() => void deleteHook(hook.hook_id)}
                      >
                        <Button size="small" danger icon={<DeleteOutlined />} aria-label={L("governance.delete")} />
                      </Popconfirm>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="settings-domain-section">
          <SectionHeader
            title={L("generated.schedulesTitle")}
            subtitle={L("governance.subtitle.schedules")}
            action={
              <>
                <Button icon={<ReloadOutlined />} onClick={() => void checkSchedules()}>{L("governance.checkNow")}</Button>
                <Button type="primary" icon={<PlusOutlined />} onClick={() => openDialog("schedule")}>
                  {L("governance.addSchedule")}
                </Button>
              </>
            }
          />
          <div className="table-shell compact-table">
            <table>
              <thead><tr><th>{L("governance.id")}</th><th>{L("governance.cron")}</th><th>{L("governance.action")}</th><th /></tr></thead>
              <tbody>
                {!schedules?.length ? <tr><td colSpan={4} className="muted">{L("governance.empty.schedulesCta")}</td></tr> : null}
                {schedules?.map((schedule) => (
                  <tr key={schedule.schedule_id}>
                    <td>{schedule.schedule_id}</td>
                    <td>{schedule.cron}</td>
                    <td title={schedule.action}>{governanceOptionLabel("scheduleAction", schedule.action, L)}</td>
                    <td className="governance-row-action">
                      <Popconfirm
                        title={L("governance.confirmDelete", { name: schedule.schedule_id })}
                        okText={L("governance.delete")}
                        cancelText={L("common.cancel")}
                        onConfirm={() => void deleteSchedule(schedule.schedule_id)}
                      >
                        <Button size="small" danger icon={<DeleteOutlined />} aria-label={L("governance.delete")} />
                      </Popconfirm>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="settings-domain-section">
          <SectionHeader
            title={L("generated.notificationRulesTitle")}
            subtitle={L("governance.subtitle.notifications")}
            action={
              <Button type="primary" icon={<PlusOutlined />} onClick={() => openDialog("rule")}>
                {L("governance.addRule")}
              </Button>
            }
          />
          <div className="table-shell compact-table">
            <table>
              <thead><tr><th>{L("governance.id")}</th><th>{L("governance.events")}</th><th>{L("governance.channel")}</th><th /></tr></thead>
              <tbody>
                {!rules?.length ? <tr><td colSpan={4} className="muted">{L("governance.empty.rulesCta")}</td></tr> : null}
                {rules?.map((rule) => (
                  <tr key={rule.rule_id}>
                    <td>{rule.rule_id}</td>
                    <td>{rule.event_types.join(", ")}</td>
                    <td title={rule.channel}>{governanceOptionLabel("channel", rule.channel, L)}</td>
                    <td className="governance-row-action">
                      <Popconfirm
                        title={L("governance.confirmDelete", { name: rule.rule_id })}
                        okText={L("governance.delete")}
                        cancelText={L("common.cancel")}
                        onConfirm={() => void deleteRule(rule.rule_id)}
                      >
                        <Button size="small" danger icon={<DeleteOutlined />} aria-label={L("governance.delete")} />
                      </Popconfirm>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <h3>{L("generated.notificationOutboxTitle")}</h3>
          <div className="table-shell compact-table">
            <table>
              <thead><tr><th>{L("governance.event")}</th><th>{L("governance.channel")}</th><th>{L("governance.message")}</th></tr></thead>
              <tbody>
                {!outbox?.length ? <tr><td colSpan={3} className="muted">{L("governance.empty.outbox")}</td></tr> : null}
                {outbox?.slice(-8).reverse().map((item, index) => (
                  <tr key={index}>
                    <td>{item.event_type}</td>
                    <td title={item.channel}>{governanceOptionLabel("channel", item.channel, L)}</td>
                    <td title={item.message}>{compactMessage(item.message)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="settings-domain-section">
          <SectionHeader
            title={L("generated.secretsTitle")}
            subtitle={L("governance.subtitle.secrets")}
            action={
              <>
                <Popconfirm
                  title={L("governance.confirmRotate")}
                  okText={L("governance.rotateKey")}
                  cancelText={L("common.cancel")}
                  onConfirm={() => void rotateSecrets()}
                >
                  <Button>{L("governance.rotateKey")}</Button>
                </Popconfirm>
                <Button type="primary" icon={<PlusOutlined />} onClick={() => openDialog("secret")}>
                  {L("governance.saveSecret")}
                </Button>
              </>
            }
          />
          <div>
            {!secrets?.length ? <span className="muted">{L("governance.empty.secrets")}</span> : null}
            {secrets?.map((name) => (
              <Popconfirm
                key={name}
                title={L("governance.confirmDelete", { name })}
                okText={L("governance.delete")}
                cancelText={L("common.cancel")}
                onConfirm={() => void deleteSecret(name)}
              >
                <Tag className="governance-secret-tag">{name}</Tag>
              </Popconfirm>
            ))}
          </div>
        </section>

        {/* Same registry as the MCP page, aggregated here: this is the overview
            an operator uses to see every service's state and configure it
            quickly, rather than hunting through each connector. */}
        <section className="settings-domain-section">
          <SectionHeader title={L("governance.providersTitle")} subtitle={L("governance.subtitle.providers")} />
          <CredentialProvidersPanel t={L} runAction={runAction} />
        </section>

        <section className="settings-domain-section">
          <SectionHeader title={L("generated.retentionConfigAuditTitle")} subtitle={L("governance.subtitle.retention")} />
          <Space wrap>
            <Button onClick={() => void runRetention(true)}>{L("governance.retentionDryRun")}</Button>
            <Popconfirm
              title={L("governance.confirmRunRetention")}
              okText={L("governance.runRetention")}
              cancelText={L("common.cancel")}
              onConfirm={() => void runRetention(false)}
            >
              <Button danger>{L("governance.runRetention")}</Button>
            </Popconfirm>
          </Space>
          <div className="table-shell compact-table">
            <table>
              <thead><tr><th>{L("governance.snapshot")}</th><th>{L("governance.path")}</th><th /></tr></thead>
              <tbody>
                {!snapshots?.length ? <tr><td colSpan={3} className="muted">{L("governance.empty.snapshots")}</td></tr> : null}
                {snapshots?.slice(0, 10).map((snapshot) => (
                  <tr key={snapshot.snapshot_id}>
                    <td>{snapshot.snapshot_id}</td>
                    <td>{snapshot.path}</td>
                    <td className="governance-row-action">
                      <Popconfirm
                        title={L("governance.confirmRollback", { name: snapshot.snapshot_id })}
                        okText={L("governance.rollback")}
                        cancelText={L("common.cancel")}
                        onConfirm={() => void rollbackConfig(snapshot.snapshot_id)}
                      >
                        <Button size="small">{L("governance.rollback")}</Button>
                      </Popconfirm>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="settings-domain-section">
          <SectionHeader
            title={L("generated.localModelDiscoveryTitle")}
            subtitle={L("governance.subtitle.discovery")}
            action={
              <Button icon={<ReloadOutlined />} onClick={() => void discoverModels()}>
                {L("governance.discoverEndpoints")}
              </Button>
            }
          />
          {discovery?.endpoints?.length ? (
            <div className="table-shell compact-table">
              <table>
                <thead><tr><th>{L("governance.baseUrl")}</th><th>{L("governance.models")}</th></tr></thead>
                <tbody>
                  {discovery.endpoints.map((endpoint) => (
                    <tr key={endpoint.base_url}><td>{endpoint.base_url}</td><td>{endpoint.models.join(", ")}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : discovery ? (
            <Alert type="info" showIcon message={L("governance.noEndpoints")} />
          ) : (
            <p className="muted">{L("governance.empty.discovery")}</p>
          )}
        </section>
      </Space>

      <Modal
        open={dialog === "hook"}
        width={460}
        title={L("governance.addHook")}
        okText={L("governance.addHook")}
        cancelText={L("common.cancel")}
        confirmLoading={saving}
        onOk={() => hookFormInstance.submit()}
        onCancel={closeDialog}
        destroyOnHidden
      >
        <Form form={hookFormInstance} layout="vertical" onFinish={submitHook}>
          <Form.Item
            name="hook_id"
            label={L("governance.field.hookId")}
            extra={L("governance.field.hookIdHint")}
            rules={[
              { required: true, message: L("governance.error.hookIdRequired") },
              { pattern: ID_PATTERN, message: L("governance.error.idPattern") },
            ]}
          >
            <Input placeholder="notify-on-worker-failure" autoComplete="off" />
          </Form.Item>
          <Form.Item
            name="event_patterns"
            label={L("governance.field.eventPatterns")}
            extra={L("governance.field.eventPatternsHint")}
            rules={[{ required: true, message: L("governance.error.eventPatternsRequired") }]}
          >
            <Input placeholder="agent_runtime.worker_reported:failed" autoComplete="off" />
          </Form.Item>
          <Form.Item name="actions" label={L("governance.field.hookAction")}>
            <Select options={HOOK_ACTIONS.map((item) => ({ value: item, label: governanceOptionLabel("hookAction", item, L) }))} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={dialog === "schedule"}
        width={460}
        title={L("governance.addSchedule")}
        okText={L("governance.addSchedule")}
        cancelText={L("common.cancel")}
        confirmLoading={saving}
        onOk={() => scheduleFormInstance.submit()}
        onCancel={closeDialog}
        destroyOnHidden
      >
        <Form form={scheduleFormInstance} layout="vertical" onFinish={submitSchedule}>
          <Form.Item
            name="schedule_id"
            label={L("governance.field.scheduleId")}
            extra={L("governance.field.scheduleIdHint")}
            rules={[
              { required: true, message: L("governance.error.scheduleIdRequired") },
              { pattern: ID_PATTERN, message: L("governance.error.idPattern") },
            ]}
          >
            <Input placeholder="weekly-rescan" autoComplete="off" />
          </Form.Item>
          <Form.Item
            name="cron"
            label={L("governance.field.cron")}
            extra={L("governance.field.cronHint")}
            rules={[
              { required: true, message: L("governance.error.cronInvalid") },
              {
                validator: async (_rule, value: string) =>
                  String(value || "").trim().split(/\s+/).length === 5
                    ? undefined
                    : Promise.reject(new Error(L("governance.error.cronInvalid"))),
              },
            ]}
          >
            <Input placeholder="0 3 * * 0" autoComplete="off" />
          </Form.Item>
          <Form.Item name="action" label={L("governance.field.scheduleAction")}>
            <Select options={SCHEDULE_ACTIONS.map((item) => ({ value: item, label: governanceOptionLabel("scheduleAction", item, L) }))} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={dialog === "rule"}
        width={460}
        title={L("governance.addRule")}
        okText={L("governance.addRule")}
        cancelText={L("common.cancel")}
        confirmLoading={saving}
        onOk={() => ruleFormInstance.submit()}
        onCancel={closeDialog}
        destroyOnHidden
      >
        <Form form={ruleFormInstance} layout="vertical" onFinish={submitRule}>
          <Form.Item
            name="rule_id"
            label={L("governance.field.ruleId")}
            extra={L("governance.field.ruleIdHint")}
            rules={[
              { required: true, message: L("governance.error.ruleIdRequired") },
              { pattern: ID_PATTERN, message: L("governance.error.idPattern") },
            ]}
          >
            <Input placeholder="notify-on-worker-failure" autoComplete="off" />
          </Form.Item>
          <Form.Item
            name="event_types"
            label={L("governance.field.eventTypes")}
            extra={L("governance.field.eventTypesHint")}
            rules={[{ required: true, message: L("governance.error.eventTypesRequired") }]}
          >
            <Input placeholder="agent_runtime.worker_reported:failed" autoComplete="off" />
          </Form.Item>
          <Form.Item name="channel" label={L("governance.field.channel")}>
            <Select options={NOTIFICATION_CHANNELS.map((item) => ({ value: item, label: governanceOptionLabel("channel", item, L) }))} />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(prev, next) => prev.channel !== next.channel}>
            {({ getFieldValue }) =>
              getFieldValue("channel") === "webhook" ? (
                <Form.Item name="webhook_url" label={L("governance.field.webhookUrl")}>
                  <Input placeholder="https://example.internal/hooks/netsec" autoComplete="off" />
                </Form.Item>
              ) : null
            }
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={dialog === "secret"}
        width={460}
        title={L("governance.saveSecret")}
        okText={L("governance.saveSecret")}
        cancelText={L("common.cancel")}
        confirmLoading={saving}
        onOk={() => secretFormInstance.submit()}
        onCancel={closeDialog}
        destroyOnHidden
      >
        <Form form={secretFormInstance} layout="vertical" onFinish={submitSecret}>
          <Form.Item
            name="name"
            label={L("governance.field.secretName")}
            extra={L("governance.field.secretNameHint")}
            rules={[{ required: true, message: L("governance.error.secretNameRequired") }]}
          >
            {/* Known credentials are offered with their purpose so an operator
                does not have to recall an exact env-var name; free text still
                works for anything not in the registry. */}
            <AutoComplete
              options={credentialSpecs.map((spec) => ({
                value: spec.name,
                label: `${spec.name} · ${spec.label}${spec.required ? "" : ` · ${L("settings.mcp.credentialOptional")}`}`,
              }))}
              filterOption={(input, option) =>
                String(option?.value || "").toLowerCase().includes(input.toLowerCase()) ||
                String(option?.label || "").toLowerCase().includes(input.toLowerCase())
              }
            >
              <Input placeholder="internal_api_token" autoComplete="off" />
            </AutoComplete>
          </Form.Item>
          <Form.Item
            name="value"
            label={L("governance.field.secretValue")}
            rules={[{ required: true, message: L("governance.error.secretValueRequired") }]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}

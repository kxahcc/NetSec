import { useState } from "react";
import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { PlusOutlined, DeleteOutlined, ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Input, Modal, Popconfirm, Select, Space, Tag, Tooltip } from "antd";

import { api } from "../../api";
import type { RunAction } from "../tasks/task-center-support";

type GovernancePanelProps = {
  L: (key: string, params?: Record<string, string | number>) => string;
  runAction: RunAction;
};

/**
 * Hook actions, schedule actions and notification channels are machine values
 * stored in the governance store.  The console renders the localized label and
 * keeps the raw value in the option value / element title so scripts and API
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

/** One labelled control; `error` switches it to the invalid state in place. */
function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <label className="governance-field">
      <span className="governance-field-label">{label}</span>
      {children}
      {error ? (
        <span className="governance-field-error">{error}</span>
      ) : hint ? (
        <span className="governance-field-hint">{hint}</span>
      ) : null}
    </label>
  );
}

function SectionHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle: string;
  action?: ReactNode;
}) {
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
  const [hookForm, setHookForm] = useState({ hook_id: "", event_patterns: "agent_runtime.", actions: "notify" });
  const [scheduleForm, setScheduleForm] = useState({ schedule_id: "", cron: "0 3 * * 0", action: "rescan" });
  const [notifyForm, setNotifyForm] = useState({
    rule_id: "",
    event_types: "agent_runtime.worker_reported:failed",
    channel: "desktop",
    webhook_url: "",
  });
  const [secretForm, setSecretForm] = useState({ name: "", value: "" });
  const [dialog, setDialog] = useState<"" | "hook" | "schedule" | "rule" | "secret">("");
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

  const closeDialog = () => {
    setDialog("");
  };

  const openDialog = (kind: "hook" | "schedule" | "rule" | "secret") => {
    if (kind === "hook") setHookForm({ hook_id: "", event_patterns: "agent_runtime.", actions: "notify" });
    if (kind === "schedule") setScheduleForm({ schedule_id: "", cron: "0 3 * * 0", action: "rescan" });
    if (kind === "rule")
      setNotifyForm({ rule_id: "", event_types: "agent_runtime.worker_reported:failed", channel: "desktop", webhook_url: "" });
    if (kind === "secret") setSecretForm({ name: "", value: "" });
    setDialog(kind);
  };

  // Validation runs live so the primary button stays disabled until the form is
  // valid; the message only appears after the operator tried to submit.
  const hookIdError = !ID_PATTERN.test(hookForm.hook_id.trim()) ? L("governance.error.hookIdRequired") : "";
  const hookPatternError = hookForm.event_patterns.trim() ? "" : L("governance.error.eventPatternsRequired");
  const hookError = hookIdError || hookPatternError;
  const scheduleIdError = !ID_PATTERN.test(scheduleForm.schedule_id.trim())
    ? L("governance.error.scheduleIdRequired")
    : "";
  const cronError = scheduleForm.cron.trim().split(/\s+/).length === 5 ? "" : L("governance.error.cronInvalid");
  const scheduleError = scheduleIdError || cronError;
  const ruleIdError = !ID_PATTERN.test(notifyForm.rule_id.trim()) ? L("governance.error.ruleIdRequired") : "";
  const ruleEventError = notifyForm.event_types.trim() ? "" : L("governance.error.eventTypesRequired");
  const ruleError = ruleIdError || ruleEventError;
  const secretNameError = secretForm.name.trim() ? "" : L("governance.error.secretNameRequired");
  const secretValueError = secretForm.value ? "" : L("governance.error.secretValueRequired");
  const secretError = secretNameError || secretValueError;

  const submitHook = () =>
    runAction(async () => {
      await api.upsertHook(hookForm.hook_id.trim(), {
        event_patterns: hookForm.event_patterns.split(",").map((item) => item.trim()).filter(Boolean),
        actions: [hookForm.actions],
      });
      await hooksQuery.refetch();
      flash(L("governance.hookSaved"));
      closeDialog();
    }, L("governance.saveHook"));

  const submitSchedule = () =>
    runAction(async () => {
      await api.upsertSchedule(scheduleForm.schedule_id.trim(), {
        cron: scheduleForm.cron.trim(),
        action: scheduleForm.action,
      });
      await schedulesQuery.refetch();
      flash(L("governance.scheduleSaved"));
      closeDialog();
    }, L("governance.saveSchedule"));

  const submitRule = () =>
    runAction(async () => {
      await api.upsertNotificationRule(notifyForm.rule_id.trim(), {
        event_types: notifyForm.event_types.split(",").map((item) => item.trim()).filter(Boolean),
        channel: notifyForm.channel,
        webhook_url: notifyForm.webhook_url,
      });
      await notifyQuery.refetch();
      flash(L("governance.ruleSaved"));
      closeDialog();
    }, L("governance.saveRule"));

  const submitSecret = () =>
    runAction(async () => {
      await api.upsertSecret(secretForm.name.trim(), secretForm.value);
      await secretsQuery.refetch();
      flash(L("governance.secretSaved"));
      closeDialog();
    }, L("governance.saveSecret"));

  const discoverModels = () =>
    runAction(async () => {
      const result = (await api.modelDiscovery()) as { endpoints?: { base_url: string; models: string[] }[] };
      setDiscovery(result);
    }, L("governance.discoverEndpoints"));

  const deleteHook = (hookId: string) =>
    runAction(async () => {
      await api.deleteHook(hookId);
      await hooksQuery.refetch();
      flash(L("governance.hookDeleted", { name: hookId }));
    }, L("governance.deleteHook"));

  const deleteSchedule = (scheduleId: string) =>
    runAction(async () => {
      await api.deleteSchedule(scheduleId);
      await schedulesQuery.refetch();
      flash(L("governance.scheduleDeleted", { name: scheduleId }));
    }, L("governance.deleteSchedule"));

  const deleteRule = (ruleId: string) =>
    runAction(async () => {
      await api.deleteNotificationRule(ruleId);
      await notifyQuery.refetch();
      flash(L("governance.ruleDeleted", { name: ruleId }));
    }, L("governance.deleteRule"));

  const deleteSecret = (name: string) =>
    runAction(async () => {
      await api.deleteSecret(name);
      await secretsQuery.refetch();
      flash(L("governance.secretDeleted", { name }));
    }, L("governance.deleteSecret"));

  const checkSchedules = () =>
    runAction(async () => {
      await api.checkSchedules();
      flash(L("governance.scheduleCheckDone"));
    }, L("governance.checkNow"));

  const rotateSecrets = () =>
    runAction(async () => {
      await api.rotateSecrets();
      flash(L("governance.secretsRotated"));
    }, L("governance.rotateKey"));

  const runRetention = (dryRun: boolean) =>
    runAction(async () => {
      await api.runRetention(dryRun);
      flash(dryRun ? L("governance.retentionDryRunDone") : L("governance.retentionCleaned"));
    }, dryRun ? L("governance.retentionDryRun") : L("governance.runRetention"));

  const rollbackConfig = (snapshotId: string) =>
    runAction(async () => {
      await api.rollbackConfig(snapshotId);
      flash(L("governance.configRolledBack"));
    }, L("governance.rollback"));

  const hooks = (hooksQuery.data as { hooks?: { hook_id: string; event_patterns: string[]; actions: string[] }[] } | undefined)?.hooks;
  const schedules = (schedulesQuery.data as { schedules?: { schedule_id: string; cron: string; action: string }[] } | undefined)?.schedules;
  const rules = (notifyQuery.data as { rules?: { rule_id: string; event_types: string[]; channel: string }[] } | undefined)?.rules;
  const outbox = (outboxQuery.data as { notifications?: { event_type: string; channel: string; message: string }[] } | undefined)?.notifications;
  const secrets = (secretsQuery.data as { secrets?: string[] } | undefined)?.secrets;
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
                {!hooks?.length ? (
                  <tr><td colSpan={4} className="muted">{L("governance.empty.hooksCta")}</td></tr>
                ) : null}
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
                        onConfirm={() => deleteHook(hook.hook_id)}
                      >
                        <Button size="small" danger icon={<DeleteOutlined />} />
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
              <Space wrap>
                <Button icon={<ReloadOutlined />} onClick={checkSchedules}>{L("governance.checkNow")}</Button>
                <Button type="primary" icon={<PlusOutlined />} onClick={() => openDialog("schedule")}>
                  {L("governance.addSchedule")}
                </Button>
              </Space>
            }
          />
          <div className="table-shell compact-table">
            <table>
              <thead><tr><th>{L("governance.id")}</th><th>{L("governance.cron")}</th><th>{L("governance.action")}</th><th /></tr></thead>
              <tbody>
                {!schedules?.length ? (
                  <tr><td colSpan={4} className="muted">{L("governance.empty.schedulesCta")}</td></tr>
                ) : null}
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
                        onConfirm={() => deleteSchedule(schedule.schedule_id)}
                      >
                        <Button size="small" danger icon={<DeleteOutlined />} />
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
                {!rules?.length ? (
                  <tr><td colSpan={4} className="muted">{L("governance.empty.rulesCta")}</td></tr>
                ) : null}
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
                        onConfirm={() => deleteRule(rule.rule_id)}
                      >
                        <Button size="small" danger icon={<DeleteOutlined />} />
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
              <Space wrap>
                <Popconfirm
                  title={L("governance.confirmRotate")}
                  okText={L("governance.rotateKey")}
                  cancelText={L("common.cancel")}
                  onConfirm={rotateSecrets}
                >
                  <Button>{L("governance.rotateKey")}</Button>
                </Popconfirm>
                <Button type="primary" icon={<PlusOutlined />} onClick={() => openDialog("secret")}>
                  {L("governance.saveSecret")}
                </Button>
              </Space>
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
                onConfirm={() => deleteSecret(name)}
              >
                <Tag className="governance-secret-tag">{name}</Tag>
              </Popconfirm>
            ))}
          </div>
        </section>

        <section className="settings-domain-section">
          <SectionHeader title={L("generated.retentionConfigAuditTitle")} subtitle={L("governance.subtitle.retention")} />
          <Space wrap>
            <Button onClick={() => runRetention(true)}>{L("governance.retentionDryRun")}</Button>
            <Popconfirm
              title={L("governance.confirmRunRetention")}
              okText={L("governance.runRetention")}
              cancelText={L("common.cancel")}
              onConfirm={() => runRetention(false)}
            >
              <Button danger>{L("governance.runRetention")}</Button>
            </Popconfirm>
          </Space>
          <div className="table-shell compact-table" style={{ marginTop: 12 }}>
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
                        onConfirm={() => rollbackConfig(snapshot.snapshot_id)}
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
              <Button icon={<ReloadOutlined />} onClick={discoverModels}>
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
        title={L("governance.addHook")}
        okText={L("governance.addHook")}
        cancelText={L("common.cancel")}
        okButtonProps={{ disabled: Boolean(hookError) }}
        onOk={submitHook}
        onCancel={closeDialog}
        destroyOnHidden
      >
        <div className="governance-dialog">
          <Field
            label={L("governance.field.hookId")}
            hint={L("governance.field.hookIdHint")}
            error={hookForm.hook_id.trim() ? hookError : ""}
          >
            <Input
              status={hookForm.hook_id.trim() && hookError ? "error" : ""}
              value={hookForm.hook_id}
              onChange={(event) => setHookForm({ ...hookForm, hook_id: event.target.value })}
            />
          </Field>
          <Field
            label={L("governance.field.eventPatterns")}
            hint={L("governance.field.eventPatternsHint")}
            error={hookPatternError}
          >
            <Input
              status={hookPatternError ? "error" : ""}
              value={hookForm.event_patterns}
              onChange={(event) => setHookForm({ ...hookForm, event_patterns: event.target.value })}
            />
          </Field>
          <Field label={L("governance.field.hookAction")}>
            <Select
              value={hookForm.actions}
              onChange={(actions) => setHookForm({ ...hookForm, actions })}
              options={HOOK_ACTIONS.map((item) => ({ value: item, label: governanceOptionLabel("hookAction", item, L) }))}
            />
          </Field>
        </div>
      </Modal>

      <Modal
        open={dialog === "schedule"}
        title={L("governance.addSchedule")}
        okText={L("governance.addSchedule")}
        cancelText={L("common.cancel")}
        okButtonProps={{ disabled: Boolean(scheduleError) }}
        onOk={submitSchedule}
        onCancel={closeDialog}
        destroyOnHidden
      >
        <div className="governance-dialog">
          <Field
            label={L("governance.field.scheduleId")}
            hint={L("governance.field.scheduleIdHint")}
            error={scheduleForm.schedule_id.trim() ? scheduleIdError : ""}
          >
            <Input
              status={scheduleIdError && scheduleForm.schedule_id.trim() ? "error" : ""}
              value={scheduleForm.schedule_id}
              onChange={(event) => setScheduleForm({ ...scheduleForm, schedule_id: event.target.value })}
            />
          </Field>
          <Field
            label={L("governance.field.cron")}
            hint={L("governance.field.cronHint")}
            error={cronError}
          >
            <Input
              status={cronError ? "error" : ""}
              value={scheduleForm.cron}
              onChange={(event) => setScheduleForm({ ...scheduleForm, cron: event.target.value })}
            />
          </Field>
          <Field label={L("governance.field.scheduleAction")}>
            <Select
              value={scheduleForm.action}
              onChange={(action) => setScheduleForm({ ...scheduleForm, action })}
              options={SCHEDULE_ACTIONS.map((item) => ({ value: item, label: governanceOptionLabel("scheduleAction", item, L) }))}
            />
          </Field>
        </div>
      </Modal>

      <Modal
        open={dialog === "rule"}
        title={L("governance.addRule")}
        okText={L("governance.addRule")}
        cancelText={L("common.cancel")}
        okButtonProps={{ disabled: Boolean(ruleError) }}
        onOk={submitRule}
        onCancel={closeDialog}
        destroyOnHidden
      >
        <div className="governance-dialog">
          <Field
            label={L("governance.field.ruleId")}
            hint={L("governance.field.ruleIdHint")}
            error={notifyForm.rule_id.trim() ? ruleIdError : ""}
          >
            <Input
              status={ruleIdError && notifyForm.rule_id.trim() ? "error" : ""}
              value={notifyForm.rule_id}
              onChange={(event) => setNotifyForm({ ...notifyForm, rule_id: event.target.value })}
            />
          </Field>
          <Field
            label={L("governance.field.eventTypes")}
            hint={L("governance.field.eventTypesHint")}
            error={ruleEventError}
          >
            <Input
              status={ruleEventError ? "error" : ""}
              value={notifyForm.event_types}
              onChange={(event) => setNotifyForm({ ...notifyForm, event_types: event.target.value })}
            />
          </Field>
          <Field label={L("governance.field.channel")}>
            <Select
              value={notifyForm.channel}
              onChange={(channel) => setNotifyForm({ ...notifyForm, channel })}
              options={NOTIFICATION_CHANNELS.map((item) => ({ value: item, label: governanceOptionLabel("channel", item, L) }))}
            />
          </Field>
          {notifyForm.channel === "webhook" ? (
            <Field label={L("governance.field.webhookUrl")}>
              <Input
                value={notifyForm.webhook_url}
                onChange={(event) => setNotifyForm({ ...notifyForm, webhook_url: event.target.value })}
              />
            </Field>
          ) : null}
        </div>
      </Modal>

      <Modal
        open={dialog === "secret"}
        title={L("governance.saveSecret")}
        okText={L("governance.saveSecret")}
        cancelText={L("common.cancel")}
        okButtonProps={{ disabled: Boolean(secretError) }}
        onOk={submitSecret}
        onCancel={closeDialog}
        destroyOnHidden
      >
        <div className="governance-dialog">
          <Field
            label={L("governance.field.secretName")}
            hint={L("governance.field.secretNameHint")}
            error={secretForm.name.trim() ? secretNameError : ""}
          >
            <Input
              status={secretNameError && secretForm.name.trim() ? "error" : ""}
              value={secretForm.name}
              onChange={(event) => setSecretForm({ ...secretForm, name: event.target.value })}
            />
          </Field>
          <Field label={L("governance.field.secretValue")} error={secretForm.value ? secretValueError : ""}>
            <Input.Password
              status={secretValueError && secretForm.value ? "error" : ""}
              value={secretForm.value}
              onChange={(event) => setSecretForm({ ...secretForm, value: event.target.value })}
            />
          </Field>
        </div>
      </Modal>
    </div>
  );
}

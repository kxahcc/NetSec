import { useState } from "react";
import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Alert, Button, Input, Select, Space, Tag } from "antd";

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

function governanceOptionLabel(
  prefix: "hookAction" | "scheduleAction" | "channel",
  value: string,
  L: (key: string, params?: Record<string, string | number>) => string,
): string {
  const key = `governance.${prefix}.${value}`;
  const label = L(key);
  return label && label !== key ? label : value;
}

/** One labelled control with its example/hint underneath. */
function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="governance-field">
      <span className="governance-field-label">{label}</span>
      {children}
      {hint ? <span className="governance-field-hint">{hint}</span> : null}
    </label>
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
  const [discovery, setDiscovery] = useState<{ endpoints?: { base_url: string; models: string[] }[] } | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const hooksQuery = useQuery({ queryKey: ["governance", "hooks"], queryFn: api.hooks });
  const schedulesQuery = useQuery({ queryKey: ["governance", "schedules"], queryFn: api.schedules });
  const notifyQuery = useQuery({ queryKey: ["governance", "notifications"], queryFn: api.notificationRules });
  const outboxQuery = useQuery({ queryKey: ["governance", "outbox"], queryFn: api.notificationOutbox });
  const secretsQuery = useQuery({ queryKey: ["governance", "secrets"], queryFn: api.secrets });
  const auditQuery = useQuery({ queryKey: ["governance", "configAudit"], queryFn: api.configAudit });

  // Browser delivery lives in the app-level useGlobalNotifications hook so
  // notifications work on every page; this panel only manages rules/Outbox.
  const flash = (text: string) => {
    setError("");
    setMessage(text);
    window.setTimeout(() => setMessage(""), 4000);
  };

  // Validate before sending: an empty id used to produce a bare 405 from the
  // API, which read as "Method Not Allowed" to the operator.
  const reject = (text: string) => {
    setMessage("");
    setError(text);
    window.setTimeout(() => setError(""), 6000);
    return undefined;
  };

  const addHook = () => {
    if (!ID_PATTERN.test(hookForm.hook_id.trim())) return reject(L("governance.error.hookIdRequired"));
    if (!hookForm.event_patterns.trim()) return reject(L("governance.error.eventPatternsRequired"));
    return runAction(async () => {
      await api.upsertHook(hookForm.hook_id.trim(), {
        event_patterns: hookForm.event_patterns.split(",").map((item) => item.trim()).filter(Boolean),
        actions: [hookForm.actions],
      });
      await hooksQuery.refetch();
      flash(L("governance.hookSaved"));
    }, L("governance.saveHook"));
  };

  const addSchedule = () => {
    if (!ID_PATTERN.test(scheduleForm.schedule_id.trim())) return reject(L("governance.error.scheduleIdRequired"));
    if (scheduleForm.cron.trim().split(/\s+/).length !== 5) return reject(L("governance.error.cronInvalid"));
    return runAction(async () => {
      await api.upsertSchedule(scheduleForm.schedule_id.trim(), {
        cron: scheduleForm.cron.trim(),
        action: scheduleForm.action,
      });
      await schedulesQuery.refetch();
      flash(L("governance.scheduleSaved"));
    }, L("governance.saveSchedule"));
  };

  const addRule = () => {
    if (!ID_PATTERN.test(notifyForm.rule_id.trim())) return reject(L("governance.error.ruleIdRequired"));
    if (!notifyForm.event_types.trim()) return reject(L("governance.error.eventTypesRequired"));
    return runAction(async () => {
      await api.upsertNotificationRule(notifyForm.rule_id.trim(), {
        event_types: notifyForm.event_types.split(",").map((item) => item.trim()).filter(Boolean),
        channel: notifyForm.channel,
        webhook_url: notifyForm.webhook_url,
      });
      await notifyQuery.refetch();
      flash(L("governance.ruleSaved"));
    }, L("governance.saveRule"));
  };

  const addSecret = () => {
    if (!secretForm.name.trim() || !secretForm.value) return reject(L("governance.error.secretRequired"));
    return runAction(async () => {
      await api.upsertSecret(secretForm.name.trim(), secretForm.value);
      setSecretForm({ name: "", value: "" });
      await secretsQuery.refetch();
      flash(L("governance.secretSaved"));
    }, L("governance.saveSecret"));
  };

  const discoverModels = () =>
    runAction(async () => {
      const result = (await api.modelDiscovery()) as { endpoints?: { base_url: string; models: string[] }[] };
      setDiscovery(result);
    }, L("governance.discoverEndpoints"));

  const deleteHook = (hookId: string) =>
    runAction(async () => {
      await api.deleteHook(hookId);
      await hooksQuery.refetch();
    }, L("governance.deleteHook"));

  const deleteSchedule = (scheduleId: string) =>
    runAction(async () => {
      await api.deleteSchedule(scheduleId);
      await schedulesQuery.refetch();
    }, L("governance.deleteSchedule"));

  const deleteRule = (ruleId: string) =>
    runAction(async () => {
      await api.deleteNotificationRule(ruleId);
      await notifyQuery.refetch();
    }, L("governance.deleteRule"));

  const deleteSecret = (name: string) =>
    runAction(async () => {
      await api.deleteSecret(name);
      await secretsQuery.refetch();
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
      {error ? <Alert type="error" message={error} showIcon style={{ marginBottom: 12 }} /> : null}
      <Space orientation="vertical" style={{ width: "100%" }} size="large">
        <section className="panel">
          <h4>{L("generated.hooksTitle")}</h4>
          <p className="muted governance-steps">{L("governance.steps.hooks")}</p>
          <div className="governance-form">
            <Field label={L("governance.field.hookId")} hint={L("governance.field.hookIdHint")}>
              <Input value={hookForm.hook_id} onChange={(event) => setHookForm({ ...hookForm, hook_id: event.target.value })} />
            </Field>
            <Field label={L("governance.field.eventPatterns")} hint={L("governance.field.eventPatternsHint")}>
              <Input value={hookForm.event_patterns} onChange={(event) => setHookForm({ ...hookForm, event_patterns: event.target.value })} />
            </Field>
            <Field label={L("governance.field.hookAction")}>
              <Select
                value={hookForm.actions}
                onChange={(actions) => setHookForm({ ...hookForm, actions })}
                options={HOOK_ACTIONS.map((item) => ({ value: item, label: governanceOptionLabel("hookAction", item, L) }))}
              />
            </Field>
            <div className="governance-form-action">
              <Button type="primary" onClick={addHook}>{L("governance.addHook")}</Button>
            </div>
          </div>
          <div className="table-shell compact-table" style={{ marginTop: 12 }}>
            <table>
              <thead><tr><th>{L("governance.id")}</th><th>{L("governance.patterns")}</th><th>{L("governance.actions")}</th><th /></tr></thead>
              <tbody>
                {!hooks?.length ? <tr><td colSpan={4} className="muted">{L("governance.empty.hooks")}</td></tr> : null}
                {hooks?.map((hook) => (
                  <tr key={hook.hook_id}>
                    <td>{hook.hook_id}</td>
                    <td>{hook.event_patterns.join(", ")}</td>
                    <td title={hook.actions.join(", ")}>
                      {hook.actions.map((action) => governanceOptionLabel("hookAction", action, L)).join(", ")}
                    </td>
                    <td><Button size="small" onClick={() => deleteHook(hook.hook_id)}>{L("governance.delete")}</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.schedulesTitle")}</h4>
          <p className="muted governance-steps">{L("governance.steps.schedules")}</p>
          <div className="governance-form">
            <Field label={L("governance.field.scheduleId")} hint={L("governance.field.scheduleIdHint")}>
              <Input value={scheduleForm.schedule_id} onChange={(event) => setScheduleForm({ ...scheduleForm, schedule_id: event.target.value })} />
            </Field>
            <Field label={L("governance.field.cron")} hint={L("governance.field.cronHint")}>
              <Input value={scheduleForm.cron} onChange={(event) => setScheduleForm({ ...scheduleForm, cron: event.target.value })} />
            </Field>
            <Field label={L("governance.field.scheduleAction")}>
              <Select
                value={scheduleForm.action}
                onChange={(action) => setScheduleForm({ ...scheduleForm, action })}
                options={SCHEDULE_ACTIONS.map((item) => ({ value: item, label: governanceOptionLabel("scheduleAction", item, L) }))}
              />
            </Field>
            <div className="governance-form-action">
              <Button type="primary" onClick={addSchedule}>{L("governance.addSchedule")}</Button>
              <Button onClick={checkSchedules}>{L("governance.checkNow")}</Button>
            </div>
          </div>
          <div className="table-shell compact-table" style={{ marginTop: 12 }}>
            <table>
              <thead><tr><th>{L("governance.id")}</th><th>{L("governance.cron")}</th><th>{L("governance.action")}</th><th /></tr></thead>
              <tbody>
                {!schedules?.length ? <tr><td colSpan={4} className="muted">{L("governance.empty.schedules")}</td></tr> : null}
                {schedules?.map((schedule) => (
                  <tr key={schedule.schedule_id}>
                    <td>{schedule.schedule_id}</td>
                    <td>{schedule.cron}</td>
                    <td title={schedule.action}>{governanceOptionLabel("scheduleAction", schedule.action, L)}</td>
                    <td><Button size="small" onClick={() => deleteSchedule(schedule.schedule_id)}>{L("governance.delete")}</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.notificationRulesTitle")}</h4>
          <p className="muted governance-steps">{L("governance.steps.notifications")}</p>
          <div className="governance-form">
            <Field label={L("governance.field.ruleId")} hint={L("governance.field.ruleIdHint")}>
              <Input value={notifyForm.rule_id} onChange={(event) => setNotifyForm({ ...notifyForm, rule_id: event.target.value })} />
            </Field>
            <Field label={L("governance.field.eventTypes")} hint={L("governance.field.eventTypesHint")}>
              <Input value={notifyForm.event_types} onChange={(event) => setNotifyForm({ ...notifyForm, event_types: event.target.value })} />
            </Field>
            <Field label={L("governance.field.channel")}>
              <Select
                value={notifyForm.channel}
                onChange={(channel) => setNotifyForm({ ...notifyForm, channel })}
                options={NOTIFICATION_CHANNELS.map((item) => ({ value: item, label: governanceOptionLabel("channel", item, L) }))}
              />
            </Field>
            <Field label={L("governance.field.webhookUrl")}>
              <Input value={notifyForm.webhook_url} onChange={(event) => setNotifyForm({ ...notifyForm, webhook_url: event.target.value })} />
            </Field>
            <div className="governance-form-action">
              <Button type="primary" onClick={addRule}>{L("governance.addRule")}</Button>
            </div>
          </div>
          <div className="table-shell compact-table" style={{ marginTop: 12 }}>
            <table>
              <thead><tr><th>{L("governance.id")}</th><th>{L("governance.events")}</th><th>{L("governance.channel")}</th><th /></tr></thead>
              <tbody>
                {!rules?.length ? <tr><td colSpan={4} className="muted">{L("governance.empty.rules")}</td></tr> : null}
                {rules?.map((rule) => (
                  <tr key={rule.rule_id}>
                    <td>{rule.rule_id}</td>
                    <td>{rule.event_types.join(", ")}</td>
                    <td title={rule.channel}>{governanceOptionLabel("channel", rule.channel, L)}</td>
                    <td><Button size="small" onClick={() => deleteRule(rule.rule_id)}>{L("governance.delete")}</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <h4 style={{ marginTop: 16 }}>{L("generated.notificationOutboxTitle")}</h4>
          <div className="table-shell compact-table">
            <table>
              <thead><tr><th>{L("governance.event")}</th><th>{L("governance.channel")}</th><th>{L("governance.message")}</th></tr></thead>
              <tbody>
                {!outbox?.length ? <tr><td colSpan={3} className="muted">{L("governance.empty.outbox")}</td></tr> : null}
                {outbox?.slice(-8).reverse().map((item, index) => (
                  <tr key={index}>
                    <td>{item.event_type}</td>
                    <td title={item.channel}>{governanceOptionLabel("channel", item.channel, L)}</td>
                    <td>{item.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.secretsTitle")}</h4>
          <p className="muted governance-steps">{L("governance.steps.secrets")}</p>
          <div className="governance-form">
            <Field label={L("governance.field.secretName")} hint={L("governance.field.secretNameHint")}>
              <Input value={secretForm.name} onChange={(event) => setSecretForm({ ...secretForm, name: event.target.value })} />
            </Field>
            <Field label={L("governance.field.secretValue")}>
              <Input.Password value={secretForm.value} onChange={(event) => setSecretForm({ ...secretForm, value: event.target.value })} />
            </Field>
            <div className="governance-form-action">
              <Button type="primary" onClick={addSecret}>{L("governance.saveSecret")}</Button>
              <Button onClick={rotateSecrets}>{L("governance.rotateKey")}</Button>
            </div>
          </div>
          <div style={{ marginTop: 10 }}>
            {!secrets?.length ? <span className="muted">{L("governance.empty.secrets")}</span> : null}
            {secrets?.map((name) => (
              <Tag key={name} closable onClose={() => deleteSecret(name)}>{name}</Tag>
            ))}
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.retentionConfigAuditTitle")}</h4>
          <p className="muted governance-steps">{L("governance.steps.retention")}</p>
          <Space wrap>
            <Button onClick={() => runRetention(true)}>{L("governance.retentionDryRun")}</Button>
            <Button danger onClick={() => runRetention(false)}>{L("governance.runRetention")}</Button>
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
                    <td><Button size="small" onClick={() => rollbackConfig(snapshot.snapshot_id)}>{L("governance.rollback")}</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.localModelDiscoveryTitle")}</h4>
          <p className="muted governance-steps">{L("governance.steps.discovery")}</p>
          <Space wrap>
            <Button onClick={discoverModels}>{L("governance.discoverEndpoints")}</Button>
          </Space>
          {discovery?.endpoints?.length ? (
            <div className="table-shell compact-table" style={{ marginTop: 12 }}>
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
            <Alert type="info" showIcon message={L("governance.noEndpoints")} style={{ marginTop: 12 }} />
          ) : null}
        </section>
      </Space>
    </div>
  );
}

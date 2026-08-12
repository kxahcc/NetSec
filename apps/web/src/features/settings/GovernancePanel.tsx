import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Alert, Button, Input, Select, Space, Tag } from "antd";

import { api } from "../../api";
import type { RunAction } from "../tasks/task-center-support";

type GovernancePanelProps = {
  L: (key: string, params?: Record<string, string | number>) => string;
  runAction: RunAction;
};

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

  const hooksQuery = useQuery({ queryKey: ["governance", "hooks"], queryFn: api.hooks });
  const schedulesQuery = useQuery({ queryKey: ["governance", "schedules"], queryFn: api.schedules });
  const notifyQuery = useQuery({ queryKey: ["governance", "notifications"], queryFn: api.notificationRules });
  const outboxQuery = useQuery({ queryKey: ["governance", "outbox"], queryFn: api.notificationOutbox });
  const secretsQuery = useQuery({ queryKey: ["governance", "secrets"], queryFn: api.secrets });
  const auditQuery = useQuery({ queryKey: ["governance", "configAudit"], queryFn: api.configAudit });

  useEffect(() => {
    if (typeof window === "undefined" || !("Notification" in window)) {
      return;
    }
    if (Notification.permission === "default") {
      void Notification.requestPermission();
    }
    const source = new EventSource("/notifications/stream");
    source.onmessage = (event) => {
      try {
        const row = JSON.parse(event.data) as { event_type?: string; message?: string };
        if (Notification.permission === "granted") {
          new Notification(`NetSec: ${row.event_type || "event"}`, { body: row.message || "" });
        }
        void outboxQuery.refetch();
      } catch {
        // Ignore malformed stream rows.
      }
    };
    return () => source.close();
  }, [outboxQuery]);

  const flash = (text: string) => {
    setMessage(text);
    window.setTimeout(() => setMessage(""), 3000);
  };

  const addHook = () =>
    runAction(async () => {
      await api.upsertHook(hookForm.hook_id.trim(), {
        event_patterns: hookForm.event_patterns.split(",").map((item) => item.trim()).filter(Boolean),
        actions: [hookForm.actions],
      });
      await hooksQuery.refetch();
      flash("Hook saved");
    }, "Save hook");

  const addSchedule = () =>
    runAction(async () => {
      await api.upsertSchedule(scheduleForm.schedule_id.trim(), {
        cron: scheduleForm.cron,
        action: scheduleForm.action,
      });
      await schedulesQuery.refetch();
      flash("Schedule saved");
    }, "Save schedule");

  const addRule = () =>
    runAction(async () => {
      await api.upsertNotificationRule(notifyForm.rule_id.trim(), {
        event_types: notifyForm.event_types.split(",").map((item) => item.trim()).filter(Boolean),
        channel: notifyForm.channel,
        webhook_url: notifyForm.webhook_url,
      });
      await notifyQuery.refetch();
      flash("Notification rule saved");
    }, "Save notification rule");

  const addSecret = () =>
    runAction(async () => {
      await api.upsertSecret(secretForm.name.trim(), secretForm.value);
      setSecretForm({ name: "", value: "" });
      await secretsQuery.refetch();
      flash("Secret saved (encrypted at rest)");
    }, "Save secret");

  const discoverModels = () =>
    runAction(async () => {
      const result = (await api.modelDiscovery()) as { endpoints?: { base_url: string; models: string[] }[] };
      setDiscovery(result);
    }, "Discover local models");

  return (
    <div className="settings-governance">
      {message ? <Alert type="success" message={message} showIcon style={{ marginBottom: 12 }} /> : null}
      <Space direction="vertical" style={{ width: "100%" }} size="large">
        <section className="panel">
          <h4>{L("generated.hooksTitle")}</h4>
          <Space wrap>
            <Input placeholder="hook id" value={hookForm.hook_id} onChange={(event) => setHookForm({ ...hookForm, hook_id: event.target.value })} style={{ width: 180 }} />
            <Input placeholder="event patterns (comma)" value={hookForm.event_patterns} onChange={(event) => setHookForm({ ...hookForm, event_patterns: event.target.value })} style={{ width: 260 }} />
            <Select
              value={hookForm.actions}
              onChange={(actions) => setHookForm({ ...hookForm, actions })}
              options={["notify", "pause", "auto_approve", "script"].map((item) => ({ value: item, label: item }))}
              style={{ width: 140 }}
            />
            <Button onClick={addHook}>Add hook</Button>
          </Space>
          <div className="table-shell compact-table" style={{ marginTop: 10 }}>
            <table>
              <thead><tr><th>id</th><th>patterns</th><th>actions</th><th /></tr></thead>
              <tbody>
                {(hooksQuery.data as { hooks?: { hook_id: string; event_patterns: string[]; actions: string[] }[] } | undefined)?.hooks?.map((hook) => (
                  <tr key={hook.hook_id}>
                    <td>{hook.hook_id}</td>
                    <td>{hook.event_patterns.join(", ")}</td>
                    <td>{hook.actions.join(", ")}</td>
                    <td><Button size="small" onClick={() => runAction(async () => { await api.deleteHook(hook.hook_id); await hooksQuery.refetch(); }, "Delete hook")}>delete</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.schedulesTitle")}</h4>
          <Space wrap>
            <Input placeholder="schedule id" value={scheduleForm.schedule_id} onChange={(event) => setScheduleForm({ ...scheduleForm, schedule_id: event.target.value })} style={{ width: 160 }} />
            <Input placeholder="cron (5 fields)" value={scheduleForm.cron} onChange={(event) => setScheduleForm({ ...scheduleForm, cron: event.target.value })} style={{ width: 200 }} />
            <Select value={scheduleForm.action} onChange={(action) => setScheduleForm({ ...scheduleForm, action })} options={["rescan", "report", "custom"].map((item) => ({ value: item, label: item }))} style={{ width: 120 }} />
            <Button onClick={addSchedule}>Add schedule</Button>
            <Button onClick={() => runAction(async () => { await api.checkSchedules(); flash("Schedule check done"); }, "Check schedules")}>Check now</Button>
          </Space>
          <div className="table-shell compact-table" style={{ marginTop: 10 }}>
            <table>
              <thead><tr><th>id</th><th>cron</th><th>action</th><th /></tr></thead>
              <tbody>
                {(schedulesQuery.data as { schedules?: { schedule_id: string; cron: string; action: string }[] } | undefined)?.schedules?.map((schedule) => (
                  <tr key={schedule.schedule_id}>
                    <td>{schedule.schedule_id}</td>
                    <td>{schedule.cron}</td>
                    <td>{schedule.action}</td>
                    <td><Button size="small" onClick={() => runAction(async () => { await api.deleteSchedule(schedule.schedule_id); await schedulesQuery.refetch(); }, "Delete schedule")}>delete</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.notificationRulesTitle")}</h4>
          <Space wrap>
            <Input placeholder="rule id" value={notifyForm.rule_id} onChange={(event) => setNotifyForm({ ...notifyForm, rule_id: event.target.value })} style={{ width: 140 }} />
            <Input placeholder="event:status patterns" value={notifyForm.event_types} onChange={(event) => setNotifyForm({ ...notifyForm, event_types: event.target.value })} style={{ width: 280 }} />
            <Select value={notifyForm.channel} onChange={(channel) => setNotifyForm({ ...notifyForm, channel })} options={["desktop", "webhook", "email"].map((item) => ({ value: item, label: item }))} style={{ width: 110 }} />
            <Input placeholder="webhook url" value={notifyForm.webhook_url} onChange={(event) => setNotifyForm({ ...notifyForm, webhook_url: event.target.value })} style={{ width: 220 }} />
            <Button onClick={addRule}>Add rule</Button>
          </Space>
          <div className="table-shell compact-table" style={{ marginTop: 10 }}>
            <table>
              <thead><tr><th>id</th><th>events</th><th>channel</th><th /></tr></thead>
              <tbody>
                {(notifyQuery.data as { rules?: { rule_id: string; event_types: string[]; channel: string }[] } | undefined)?.rules?.map((rule) => (
                  <tr key={rule.rule_id}>
                    <td>{rule.rule_id}</td>
                    <td>{rule.event_types.join(", ")}</td>
                    <td>{rule.channel}</td>
                    <td><Button size="small" onClick={() => runAction(async () => { await api.deleteNotificationRule(rule.rule_id); await notifyQuery.refetch(); }, "Delete rule")}>delete</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <h4 style={{ marginTop: 12 }}>{L("generated.notificationOutboxTitle")}</h4>
          <div className="table-shell compact-table">
            <table>
              <thead><tr><th>event</th><th>channel</th><th>message</th></tr></thead>
              <tbody>
                {(outboxQuery.data as { notifications?: { event_type: string; channel: string; message: string }[] } | undefined)?.notifications?.slice(-8).reverse().map((item, index) => (
                  <tr key={index}><td>{item.event_type}</td><td>{item.channel}</td><td>{item.message}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.secretsTitle")}</h4>
          <Space wrap>
            <Input placeholder="name" value={secretForm.name} onChange={(event) => setSecretForm({ ...secretForm, name: event.target.value })} style={{ width: 200 }} />
            <Input.Password placeholder="value" value={secretForm.value} onChange={(event) => setSecretForm({ ...secretForm, value: event.target.value })} style={{ width: 220 }} />
            <Button onClick={addSecret}>Save secret</Button>
            <Button onClick={() => runAction(async () => { await api.rotateSecrets(); flash("Secrets rotated"); }, "Rotate secrets")}>Rotate key</Button>
          </Space>
          <div style={{ marginTop: 10 }}>
            {(secretsQuery.data as { secrets?: string[] } | undefined)?.secrets?.map((name) => (
              <Tag key={name} closable onClose={() => runAction(async () => { await api.deleteSecret(name); await secretsQuery.refetch(); }, "Delete secret")}>{name}</Tag>
            ))}
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.retentionConfigAuditTitle")}</h4>
          <Space wrap>
            <Button onClick={() => runAction(async () => { await api.runRetention(true); flash("Retention dry-run done"); }, "Retention dry-run")}>Retention dry-run</Button>
            <Button onClick={() => runAction(async () => { await api.runRetention(false); flash("Retention cleaned"); }, "Run retention")}>Run retention (delete expired)</Button>
          </Space>
          <div className="table-shell compact-table" style={{ marginTop: 10 }}>
            <table>
              <thead><tr><th>snapshot</th><th>path</th><th /></tr></thead>
              <tbody>
                {(auditQuery.data as { snapshots?: { snapshot_id: string; path: string }[] } | undefined)?.snapshots?.slice(0, 10).map((snapshot) => (
                  <tr key={snapshot.snapshot_id}>
                    <td>{snapshot.snapshot_id}</td>
                    <td>{snapshot.path}</td>
                    <td><Button size="small" onClick={() => runAction(async () => { await api.rollbackConfig(snapshot.snapshot_id); flash("Config rolled back"); }, "Rollback config")}>Rollback</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel">
          <h4>{L("generated.localModelDiscoveryTitle")}</h4>
          <Space wrap>
            <Button onClick={discoverModels}>Discover local OpenAI-compatible endpoints</Button>
          </Space>
          {discovery?.endpoints?.length ? (
            <div className="table-shell compact-table" style={{ marginTop: 10 }}>
              <table>
                <thead><tr><th>base_url</th><th>models</th></tr></thead>
                <tbody>
                  {discovery.endpoints.map((endpoint) => (
                    <tr key={endpoint.base_url}><td>{endpoint.base_url}</td><td>{endpoint.models.join(", ")}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : discovery ? (
            <Alert type="info" showIcon message="No local endpoints found." style={{ marginTop: 10 }} />
          ) : null}
        </section>
      </Space>
    </div>
  );
}

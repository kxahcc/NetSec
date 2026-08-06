import { useCallback, useEffect, useState } from "react";
import { Button, Input, Pagination, Select, Tag } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import { Empty, Panel } from "../../components/ui";
import { api } from "../../api";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

type ChannelRow = {
  channel_id: string;
  label?: string;
  kind?: string;
  status?: string;
  verdict?: string;
  attempt_count?: number;
  dominant_failure_mode?: string;
  correlation_group?: string;
  next_action?: string;
  difficulty?: { tractability?: string; evidence_confidence?: number; value_score?: number };
};

type CanaryRow = {
  canary_id: string;
  kind: string;
  target: string;
  status: string;
  seen_channels: string[];
};

type ExchangeRow = {
  exchange_id: string;
  tool_id: string;
  url: string;
  status: string;
  summary: string;
};

type IntruderRunRow = {
  run_id: string;
  template_id: string;
  insertion_point: string;
  status: string;
  results?: { matched?: boolean }[];
};

export function DeepTestPage({
  L,
  engagementId,
  runAction,
}: {
  L: Localizer;
  engagementId: string | null;
  runAction: RunAction;
}) {
  const [channels, setChannels] = useState<ChannelRow[]>([]);
  const [canaries, setCanaries] = useState<CanaryRow[]>([]);
  const [exchanges, setExchanges] = useState<ExchangeRow[]>([]);
  const [templates, setTemplates] = useState<{ template_id: string; method: string; url: string }[]>([]);
  const [intruderRuns, setIntruderRuns] = useState<IntruderRunRow[]>([]);
  const [graph, setGraph] = useState<{ nodes?: unknown[]; edges?: unknown[] }>({});
  const [usage, setUsage] = useState<{ by_source?: Record<string, number> }>({});
  const [learning, setLearning] = useState<{ recommendations?: { recommendation_id: string; failure_mode: string; channel_count: number; suggested_skill_ids: string[] }[] }>({});
  const [steerChannel, setSteerChannel] = useState("");
  const [steerVerdict, setSteerVerdict] = useState("unresolved");
  const [steerNext, setSteerNext] = useState("");
  const [tick, setTick] = useState(0);
  const [channelPage, setChannelPage] = useState(1);
  const [exchangePage, setExchangePage] = useState(1);
  const [templatePage, setTemplatePage] = useState(1);
  const [intruderPage, setIntruderPage] = useState(1);
  const [templateForm, setTemplateForm] = useState({ method: "GET", url: "", body: "" });
  const [replayForm, setReplayForm] = useState({ template_id: "", method: "", body_override: "" });
  const [intruderForm, setIntruderForm] = useState({
    template_id: "",
    insertion_point: "",
    payloads: "",
    regex: "",
  });
  const [toolResult, setToolResult] = useState<Record<string, unknown> | null>(null);
  const [eventsCursor, setEventsCursor] = useState("");
  const [creatingTemplate, setCreatingTemplate] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [intruding, setIntruding] = useState(false);

  const refresh = useCallback(() => {
    if (!engagementId) return;
    void api.channelJournal(engagementId).then((payload: any) => setChannels(payload?.entries || []));
    void api.canaries(engagementId).then((payload: any) => setCanaries(payload?.canaries || []));
    void api.webTrafficExchanges(engagementId).then((payload: any) => setExchanges(payload?.exchanges || []));
    void api.webTrafficTemplates(engagementId).then((payload: any) => setTemplates(payload?.templates || []));
    void api.webTrafficIntruderRuns(engagementId).then((payload: any) => setIntruderRuns(payload?.runs || []));
    void api.channelGraph(engagementId).then((payload: any) => setGraph(payload || {}));
    void api.capabilityUsage(engagementId).then((payload: any) => setUsage(payload || {}));
    void api.learningRecommendations(engagementId).then((payload: any) => setLearning(payload || {}));
  }, [engagementId]);

  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, 15000);
    const onFocus = () => {
      setTick((value) => value + 1);
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onFocus);
    };
  }, [refresh, tick]);

  useEffect(() => {
    if (!engagementId) return;
    const timer = window.setInterval(async () => {
      try {
        const payload = (await api.engagementEvents(engagementId, eventsCursor)) as {
          events?: { event_id?: string }[];
        };
        const events = payload.events || [];
        if (events.length > 0) {
          const last = events[events.length - 1];
          if (last?.event_id && last.event_id !== eventsCursor) {
            setEventsCursor(last.event_id);
            setTick((value) => value + 1);
          }
        }
      } catch {
        // event polling must never break the dashboard
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [engagementId, eventsCursor]);

  const createTemplate = () => {
    if (!engagementId || !templateForm.url.trim()) return;
    runAction(async () => {
      await api.webTrafficCreateTemplate(engagementId, {
        actor_id: "operator",
        method: templateForm.method,
        url: templateForm.url.trim(),
        body: templateForm.body,
        body_type: templateForm.body ? "raw" : "none",
      });
      setTemplateForm((value) => ({ ...value, url: "", body: "" }));
      setTick((value) => value + 1);
    }, L("generated.deepTestTemplateFailed"));
  };

  const runReplay = () => {
    if (!engagementId || !replayForm.template_id) return;
    runAction(async () => {
      const result = await api.webTrafficReplay(engagementId, {
        actor_id: "operator",
        template_id: replayForm.template_id,
        ...(replayForm.method ? { method: replayForm.method } : {}),
        ...(replayForm.body_override ? { body_override: replayForm.body_override } : {}),
      });
      setToolResult(result as Record<string, unknown>);
    }, L("generated.deepTestReplayFailed"));
  };

  const runIntruder = () => {
    if (!engagementId || !intruderForm.template_id || !intruderForm.insertion_point.trim()) return;
    const payloads = intruderForm.payloads
      .split("\n")
      .map((item) => item.trim())
      .filter(Boolean);
    if (payloads.length === 0) return;
    runAction(async () => {
      const result = await api.webTrafficIntruderRun(engagementId, {
        actor_id: "operator",
        template_id: intruderForm.template_id,
        insertion_point: intruderForm.insertion_point.trim(),
        payloads,
        ...(intruderForm.regex ? { match_conditions: { regex: intruderForm.regex } } : {}),
      });
      setToolResult(result as Record<string, unknown>);
      setTick((value) => value + 1);
    }, L("generated.deepTestIntruderFailed"));
  };

  const recordSteering = () => {
    if (!engagementId || !steerChannel.trim()) return;
    runAction(async () => {
      await api.recordChannelJournal(engagementId, {
        actor_id: "operator",
        channel_id: steerChannel.trim(),
        kind: "web",
        verdict: steerVerdict,
        next_action: steerNext,
      });
      setSteerNext("");
      setTick((value) => value + 1);
    }, L("generated.deepTestSteeringFailed"));
  };

  const ignoreLearning = (recommendationId: string) => {
    if (!engagementId) return;
    runAction(async () => {
      await api.ignoreLearningRecommendation(engagementId, recommendationId);
      setTick((value) => value + 1);
    }, L("generated.deepTestIgnoreLearningFailed"));
  };

  const bySource = usage.by_source || {};
  const nodes = (graph.nodes || []) as { id: string; kind: string; label?: string; status?: string }[];

  return (
    <div className="workspace-page">
      <Panel title="深测看板">
        <p>{L("generated.deepTestDescription")}</p>
        <Button icon={<ReloadOutlined />} onClick={() => setTick((value) => value + 1)}>
          {L("generated.refresh")}
        </Button>
      </Panel>

      <Panel title={L("generated.deepTestTrafficTools")}>
        <h4>{L("generated.deepTestCreateTemplate")}</h4>
        <div className="panel-actions">
          <Select
            value={templateForm.method}
            onChange={(method) => setTemplateForm((value) => ({ ...value, method }))}
            options={["GET", "POST", "PUT", "PATCH", "DELETE"].map((item) => ({ value: item, label: item }))}
          />
          <Input
            placeholder="https://target/path"
            value={templateForm.url}
            onChange={(event) => setTemplateForm((value) => ({ ...value, url: event.target.value }))}
          />
          <Input
            placeholder="body (raw)"
            value={templateForm.body}
            onChange={(event) => setTemplateForm((value) => ({ ...value, body: event.target.value }))}
          />
          <Button
            type="primary"
            loading={creatingTemplate}
            onClick={() => {
              setCreatingTemplate(true);
              createTemplate();
              window.setTimeout(() => setCreatingTemplate(false), 1200);
            }}
          >
            {L("generated.deepTestCreateTemplate")}
          </Button>
        </div>
        <h4>{L("generated.deepTestReplay")}</h4>
        <div className="panel-actions">
          <Select
            placeholder="template"
            value={replayForm.template_id || undefined}
            onChange={(template_id) => setReplayForm((value) => ({ ...value, template_id }))}
            options={templates.map((template) => ({
              value: template.template_id,
              label: `${template.method} ${template.url}`,
            }))}
            style={{ minWidth: 320 }}
          />
          <Input
            placeholder="method override"
            value={replayForm.method}
            onChange={(event) => setReplayForm((value) => ({ ...value, method: event.target.value }))}
          />
          <Input
            placeholder="body override"
            value={replayForm.body_override}
            onChange={(event) => setReplayForm((value) => ({ ...value, body_override: event.target.value }))}
          />
          <Button
            loading={replaying}
            onClick={() => {
              setReplaying(true);
              runReplay();
              window.setTimeout(() => setReplaying(false), 1200);
            }}
          >
            {L("generated.deepTestReplay")}
          </Button>
        </div>
        <h4>{L("generated.deepTestIntruder")}</h4>
        <div className="panel-actions">
          <Select
            placeholder="template"
            value={intruderForm.template_id || undefined}
            onChange={(template_id) => setIntruderForm((value) => ({ ...value, template_id }))}
            options={templates.map((template) => ({
              value: template.template_id,
              label: `${template.method} ${template.url}`,
            }))}
            style={{ minWidth: 320 }}
          />
          <Input
            placeholder="insertion_point (query:id / json:name ...)"
            value={intruderForm.insertion_point}
            onChange={(event) => setIntruderForm((value) => ({ ...value, insertion_point: event.target.value }))}
          />
          <Input
            placeholder="regex condition (optional)"
            value={intruderForm.regex}
            onChange={(event) => setIntruderForm((value) => ({ ...value, regex: event.target.value }))}
          />
          <Input.TextArea
            rows={2}
            placeholder="payloads, one per line"
            value={intruderForm.payloads}
            onChange={(event) => setIntruderForm((value) => ({ ...value, payloads: event.target.value }))}
          />
          <Button
            type="primary"
            loading={intruding}
            onClick={() => {
              setIntruding(true);
              runIntruder();
              window.setTimeout(() => setIntruding(false), 1200);
            }}
          >
            {L("generated.deepTestRunIntruder")}
          </Button>
        </div>
        {toolResult ? (
          <pre className="tool-result">{JSON.stringify(toolResult, null, 2).slice(0, 2000)}</pre>
        ) : null}
      </Panel>

      <Panel title={L("generated.deepTestChannelState")}>
        <div className="panel-actions">
          <Input
            placeholder="channel_id (URL)"
            value={steerChannel}
            onChange={(event) => setSteerChannel(event.target.value)}
          />
          <Select
            value={steerVerdict}
            onChange={setSteerVerdict}
            options={[
              { value: "unresolved", label: "unresolved" },
              { value: "confirmed", label: "confirmed" },
              { value: "refuted", label: "refuted" },
              { value: "deferred", label: "deferred" },
            ]}
          />
          <Input
            placeholder="next_action"
            value={steerNext}
            onChange={(event) => setSteerNext(event.target.value)}
          />
          <Button type="primary" onClick={recordSteering}>
            {L("generated.deepTestSteer")}
          </Button>
        </div>
        {channels.length === 0 ? (
          <Empty>{L("generated.deepTestNoChannels")}</Empty>
        ) : (
          <div className="data-grid">
            {channels.slice((channelPage - 1) * 50, channelPage * 50).map((channel) => (
              <div className="data-card" key={channel.channel_id}>
                <div className="data-card-title">
                  <Tag>{channel.kind}</Tag>
                  <Tag color={channel.status === "validated" ? "green" : channel.status === "rejected" ? "red" : "blue"}>
                    {channel.status}
                  </Tag>
                  <Tag>{channel.verdict}</Tag>
                  <Tag>{channel.difficulty?.tractability || "unknown"}</Tag>
                </div>
                <div className="data-card-body">
                  <div className="data-card-label">{channel.label || channel.channel_id}</div>
                  <div>
                    attempts={channel.attempt_count ?? 0} · failure={channel.dominant_failure_mode || "-"} · group=
                    {channel.correlation_group || "-"}
                  </div>
                  {channel.next_action ? <div className="muted">{channel.next_action}</div> : null}
                </div>
              </div>
            ))}
          </div>
        )}
        {channels.length > 50 ? (
          <Pagination
            current={channelPage}
            pageSize={50}
            total={channels.length}
            onChange={setChannelPage}
            showSizeChanger={false}
          />
        ) : null}
      </Panel>

      <Panel title={L("generated.deepTestCanaries")}>
        {canaries.length === 0 ? (
          <Empty>{L("generated.deepTestNoCanaries")}</Empty>
        ) : (
          <div className="data-grid">
            {canaries.map((canary) => (
              <div className="data-card" key={canary.canary_id}>
                <div className="data-card-title">
                  <Tag color={canary.status === "confirmed" ? "green" : canary.status === "active" ? "blue" : "default"}>
                    {canary.status}
                  </Tag>
                  <Tag>{canary.kind}</Tag>
                </div>
                <div className="data-card-body">
                  <div className="data-card-label">{canary.target}</div>
                  <div>channels: {canary.seen_channels?.join(", ") || "-"}</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title={L("generated.deepTestTraffic")}>
        <h4>{L("generated.deepTestExchanges")}</h4>
        {exchanges.length === 0 ? (
          <Empty>{L("generated.deepTestNoExchanges")}</Empty>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>tool</th>
                <th>url</th>
                <th>status</th>
              </tr>
            </thead>
            <tbody>
              {exchanges.slice((exchangePage - 1) * 30, exchangePage * 30).map((exchange) => (
                <tr key={exchange.exchange_id}>
                  <td>{exchange.tool_id}</td>
                  <td>{exchange.url}</td>
                  <td>{exchange.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {exchanges.length > 30 ? (
          <Pagination
            current={exchangePage}
            pageSize={30}
            total={exchanges.length}
            onChange={setExchangePage}
            showSizeChanger={false}
          />
        ) : null}
        <h4>{L("generated.deepTestTemplates")}</h4>
        {templates.length === 0 ? (
          <Empty>{L("generated.deepTestNoTemplates")}</Empty>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>method</th>
                <th>url</th>
              </tr>
            </thead>
            <tbody>
              {templates.slice((templatePage - 1) * 20, templatePage * 20).map((template) => (
                <tr key={template.template_id}>
                  <td>{template.method}</td>
                  <td>{template.url}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {templates.length > 20 ? (
          <Pagination
            current={templatePage}
            pageSize={20}
            total={templates.length}
            onChange={setTemplatePage}
            showSizeChanger={false}
          />
        ) : null}
        <h4>{L("generated.deepTestIntruderRuns")}</h4>
        {intruderRuns.length === 0 ? (
          <Empty>{L("generated.deepTestNoIntruderRuns")}</Empty>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>run</th>
                <th>insertion</th>
                <th>matched</th>
              </tr>
            </thead>
            <tbody>
              {intruderRuns.slice((intruderPage - 1) * 20, intruderPage * 20).map((run) => (
                <tr key={run.run_id}>
                  <td>{run.run_id}</td>
                  <td>{run.insertion_point}</td>
                  <td>{run.results?.filter((item) => item.matched).length || 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {intruderRuns.length > 20 ? (
          <Pagination
            current={intruderPage}
            pageSize={20}
            total={intruderRuns.length}
            onChange={setIntruderPage}
            showSizeChanger={false}
          />
        ) : null}
      </Panel>

      <Panel title={L("generated.deepTestGraph")}>
        <div>
          nodes={nodes.length} · edges={(graph.edges || []).length}
        </div>
        {nodes.length === 0 ? (
          <Empty>{L("generated.deepTestNoGraph")}</Empty>
        ) : (
          <ChannelGraphSvg
            nodes={nodes}
            edges={(graph.edges || []) as { source: string; target: string; kind?: string }[]}
          />
        )}
      </Panel>

      <Panel title={L("generated.deepTestUsage")}>
        <div className="data-grid">
          {Object.entries(bySource).map(([source, count]) => (
            <div className="data-card" key={source}>
              <div className="data-card-label">{source}</div>
              <div>{count}</div>
            </div>
          ))}
        </div>
      </Panel>

      <Panel title={L("generated.deepTestLearning")}>
        {(learning.recommendations || []).length === 0 ? (
          <Empty>{L("generated.deepTestNoLearning")}</Empty>
        ) : (
          (learning.recommendations || []).map((recommendation) => (
            <div className="data-card" key={recommendation.recommendation_id}>
              <div className="data-card-title">
                <Tag color="orange">{recommendation.failure_mode}</Tag>
                <Tag>{recommendation.channel_count} channels</Tag>
              </div>
              <div>skills: {recommendation.suggested_skill_ids?.join(", ") || "-"}</div>
              <Button size="small" onClick={() => ignoreLearning(recommendation.recommendation_id)}>
                {L("generated.deepTestIgnoreLearning")}
              </Button>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}

function ChannelGraphSvg({
  nodes,
  edges,
}: {
  nodes: { id: string; kind: string; label?: string; status?: string }[];
  edges: { source: string; target: string; kind?: string }[];
}) {
  const byKind: Record<string, { id: string; kind: string; label?: string }[]> = {};
  for (const node of nodes) {
    (byKind[node.kind] ||= []).push(node);
  }
  const xOf: Record<string, number> = { channel: 130, chain: 380, agent: 630 };
  const pos: Record<string, { x: number; y: number }> = {};
  let rows = 0;
  for (const [kind, items] of Object.entries(byKind)) {
    const x = xOf[kind] ?? 380;
    items.forEach((node, index) => {
      pos[node.id] = { x, y: 44 + index * 64 };
      rows = Math.max(rows, index + 1);
    });
  }
  const height = Math.max(140, rows * 64 + 40);
  const kindColor: Record<string, string> = {
    channel: "#1677ff",
    chain: "#722ed1",
    agent: "#13c2c2",
  };
  return (
    <svg width="780" height={height} className="graph-svg">
      {edges.map((edge, index) => {
        const from = pos[edge.source];
        const to = pos[edge.target];
        if (!from || !to) return null;
        return (
          <line
            key={index}
            x1={from.x}
            y1={from.y}
            x2={to.x}
            y2={to.y}
            stroke="#bbb"
            strokeWidth="1"
            strokeDasharray={edge.kind === "evidence_link" ? "4 3" : undefined}
          />
        );
      })}
      {Object.entries(pos).map(([id, point]) => {
        const node = nodes.find((item) => item.id === id);
        const color = kindColor[node?.kind || ""] || "#666";
        return (
          <g key={id}>
            <circle cx={point.x} cy={point.y} r="12" fill={color} />
            <text x={point.x + 18} y={point.y + 4} fontSize="11">
              {(node?.label || node?.id || id).slice(0, 26)}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

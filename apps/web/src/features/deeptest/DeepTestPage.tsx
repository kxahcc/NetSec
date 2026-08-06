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
  const [graphPage, setGraphPage] = useState(1);
  const [templateForm, setTemplateForm] = useState({ method: "GET", url: "", body: "" });
  const [replayForm, setReplayForm] = useState({ template_id: "", method: "", body_override: "" });
  const [intruderForm, setIntruderForm] = useState({
    template_id: "",
    insertion_point: "",
    payloads: "",
    regex: "",
  });
  const [toolResult, setToolResult] = useState<Record<string, unknown> | null>(null);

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
          <Button type="primary" onClick={createTemplate}>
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
          <Button onClick={runReplay}>{L("generated.deepTestReplay")}</Button>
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
          <Button type="primary" onClick={runIntruder}>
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
          <div className="data-grid">
            {nodes.slice((graphPage - 1) * 40, graphPage * 40).map((node) => (
              <div className="data-card" key={node.id}>
                <div className="data-card-title">
                  <Tag>{node.kind}</Tag>
                  <Tag>{node.status || "-"}</Tag>
                </div>
                <div className="data-card-label">{node.label || node.id}</div>
              </div>
            ))}
          </div>
        )}
        {nodes.length > 40 ? (
          <Pagination
            current={graphPage}
            pageSize={40}
            total={nodes.length}
            onChange={setGraphPage}
            showSizeChanger={false}
          />
        ) : null}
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

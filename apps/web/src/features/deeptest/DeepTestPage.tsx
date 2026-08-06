import { useCallback, useEffect, useState } from "react";
import { Button, Input, Select, Tag } from "antd";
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
    return () => window.clearInterval(timer);
  }, [refresh, tick]);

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
            {channels.slice(0, 50).map((channel) => (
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
              {exchanges.slice(0, 30).map((exchange) => (
                <tr key={exchange.exchange_id}>
                  <td>{exchange.tool_id}</td>
                  <td>{exchange.url}</td>
                  <td>{exchange.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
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
              {templates.map((template) => (
                <tr key={template.template_id}>
                  <td>{template.method}</td>
                  <td>{template.url}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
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
              {intruderRuns.slice(0, 20).map((run) => (
                <tr key={run.run_id}>
                  <td>{run.run_id}</td>
                  <td>{run.insertion_point}</td>
                  <td>{run.results?.filter((item) => item.matched).length || 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title={L("generated.deepTestGraph")}>
        <div>
          nodes={nodes.length} · edges={(graph.edges || []).length}
        </div>
        {nodes.length === 0 ? (
          <Empty>{L("generated.deepTestNoGraph")}</Empty>
        ) : (
          <div className="data-grid">
            {nodes.slice(0, 40).map((node) => (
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

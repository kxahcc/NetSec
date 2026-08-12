import { useCallback, useEffect, useState } from "react";
import { Alert, Button, Input, Pagination, Select, Space, Tag } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import { Empty, Panel } from "../../components/ui";
import { WorkspaceOverview } from "../../components/product-workspace";
import { api } from "../../api";
import "./deeptest.css";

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

type GraphNode = { id: string; kind: string; label?: string; status?: string };
type GraphEdge = { source: string; target: string; kind?: string };
type LlmUsageRow = {
  route?: string;
  worker_kind?: string;
  model_call_count: number;
  completed_calls: number;
  failed_calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  duration_ms: number;
};
type ToolCostRow = {
  tool_id: string;
  call_count: number;
  completed: number;
  failed: number;
  total_duration_ms: number;
  avg_duration_ms: number;
  success_rate: number;
};
type SpanRow = {
  span_id: string;
  kind: string;
  label: string;
  parent_id: string;
  status: string;
  metadata?: { duration_ms?: number; tool_id?: string };
};
type LlmUsage = {
  model_call_count: number;
  completed_calls: number;
  failed_calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  duration_ms: number;
  by_provider?: LlmUsageRow[];
  by_worker_kind?: LlmUsageRow[];
};

const CHANNEL_PAGE_SIZE = 30;
const EXCHANGE_PAGE_SIZE = 20;
const TEMPLATE_PAGE_SIZE = 10;
const INTRUDER_PAGE_SIZE = 10;

const CHANNEL_STATUS_KEYS: Record<string, string> = {
  open: "generated.deepTestStatusOpen",
  in_progress: "generated.deepTestStatusInProgress",
  validated: "generated.deepTestStatusValidated",
  rejected: "generated.deepTestStatusRejected",
  deferred: "generated.deepTestStatusDeferred",
  done: "generated.deepTestStatusDone",
};

function statusLabel(status: string | undefined, L: Localizer): string {
  return L(CHANNEL_STATUS_KEYS[status || ""] || "generated.deepTestStatusUnknown");
}

function statusColor(status: string | undefined): string {
  switch (status) {
    case "validated":
    case "done":
      return "green";
    case "rejected":
      return "red";
    case "in_progress":
      return "blue";
    case "deferred":
      return "gold";
    default:
      return "default";
  }
}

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
  const [learning, setLearning] = useState<{
    recommendations?: { recommendation_id: string; failure_mode: string; channel_count: number; suggested_skill_ids: string[] }[];
  }>({});
  const [analytics, setAnalytics] = useState<{ llm_usage?: LlmUsage; tool_costs?: ToolCostRow[] } | null>(null);
  const [spans, setSpans] = useState<{ runs?: SpanRow[]; executions?: SpanRow[]; turns?: SpanRow[]; tools?: SpanRow[] }>({});
  const [playbooks, setPlaybooks] = useState<{ playbook_id: string; name: string; steps: unknown[] }[]>([]);
  const [regressionCases, setRegressionCases] = useState<{ case_id: string; name: string; target: string }[]>([]);
  const [governanceMessage, setGovernanceMessage] = useState("");
  const [steerChannel, setSteerChannel] = useState("");
  const [steerVerdict, setSteerVerdict] = useState("unresolved");
  const [steerNext, setSteerNext] = useState("");
  const [toolResult, setToolResult] = useState<Record<string, unknown> | null>(null);
  const [eventsCursor, setEventsCursor] = useState("");
  const [refreshToken, setRefreshToken] = useState(0);
  const [channelPage, setChannelPage] = useState(1);
  const [exchangePage, setExchangePage] = useState(1);
  const [templatePage, setTemplatePage] = useState(1);
  const [intruderPage, setIntruderPage] = useState(1);
  const [templateForm, setTemplateForm] = useState({ method: "GET", url: "", body: "" });
  const [replayForm, setReplayForm] = useState({ template_id: "", method: "", body_override: "" });
  const [intruderForm, setIntruderForm] = useState({ template_id: "", insertion_point: "", payloads: "", regex: "" });
  const [loading, setLoading] = useState(false);
  const [creatingTemplate, setCreatingTemplate] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [intruding, setIntruding] = useState(false);
  const [generatingLearning, setGeneratingLearning] = useState(false);
  const [loadError, setLoadError] = useState("");

  const refresh = useCallback(
    async (initial = false) => {
      if (!engagementId) return;
      if (initial) setLoading(true);
      try {
        const [channelPayload, canaryPayload, exchangePayload, templatePayload, intruderPayload, graphPayload, usagePayload, learningPayload, analyticsPayload, spansPayload, playbooksPayload, regressionPayload] =
          await Promise.all([
            api.channelJournal(engagementId),
            api.canaries(engagementId),
            api.webTrafficExchanges(engagementId),
            api.webTrafficTemplates(engagementId),
            api.webTrafficIntruderRuns(engagementId),
            api.channelGraph(engagementId),
            api.capabilityUsage(engagementId),
            api.learningRecommendations(engagementId),
            api.engagementAnalytics(engagementId),
            api.engagementSpans(engagementId),
            api.playbooks(),
            api.regression(),
          ]);
        setChannels((channelPayload as { entries?: ChannelRow[] })?.entries || []);
        setCanaries((canaryPayload as { canaries?: CanaryRow[] })?.canaries || []);
        setExchanges((exchangePayload as { exchanges?: ExchangeRow[] })?.exchanges || []);
        setTemplates((templatePayload as { templates?: { template_id: string; method: string; url: string }[] })?.templates || []);
        setIntruderRuns((intruderPayload as { runs?: IntruderRunRow[] })?.runs || []);
        setGraph((graphPayload as { nodes?: unknown[]; edges?: unknown[] }) || {});
        setUsage((usagePayload as { by_source?: Record<string, number> }) || {});
        setLearning((learningPayload as typeof learning) || {});
        setAnalytics((analyticsPayload as { llm_usage?: LlmUsage }) || null);
        setSpans((spansPayload as { runs?: SpanRow[]; executions?: SpanRow[]; turns?: SpanRow[]; tools?: SpanRow[] }) || {});
        setPlaybooks((playbooksPayload as { playbooks?: { playbook_id: string; name: string; steps: unknown[] }[] })?.playbooks || []);
        setRegressionCases((regressionPayload as { cases?: { case_id: string; name: string; target: string }[] })?.cases || []);
        setLoadError("");
      } catch (error) {
        setLoadError(error instanceof Error ? error.message : String(error));
      } finally {
        if (initial) setLoading(false);
      }
    },
    [engagementId],
  );

  useEffect(() => {
    void refresh(true);
  }, [refresh, refreshToken]);

  useEffect(() => {
    const timer = window.setInterval(() => void refresh(false), 15000);
    const onFocus = () => setRefreshToken((value) => value + 1);
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onFocus);
    };
  }, [refresh]);

  useEffect(() => {
    if (!engagementId) return;
    const timer = window.setInterval(async () => {
      try {
        const payload = (await api.engagementEvents(engagementId, eventsCursor)) as { events?: { event_id?: string }[] };
        const events = payload.events || [];
        if (events.length > 0) {
          const last = events[events.length - 1];
          if (last?.event_id && last.event_id !== eventsCursor) {
            setEventsCursor(last.event_id);
            setRefreshToken((value) => value + 1);
          }
        }
      } catch {
        // event polling must never break the dashboard
      }
    }, 10000);
    return () => window.clearInterval(timer);
  }, [engagementId, eventsCursor]);

  const createTemplate = () => {
    if (!engagementId || !templateForm.url.trim()) return;
    runAction(async () => {
      setCreatingTemplate(true);
      try {
        await api.webTrafficCreateTemplate(engagementId, {
          actor_id: "operator",
          method: templateForm.method,
          url: templateForm.url.trim(),
          body: templateForm.body,
          body_type: templateForm.body ? "raw" : "none",
        });
        setTemplateForm((value) => ({ ...value, url: "", body: "" }));
        setRefreshToken((value) => value + 1);
      } finally {
        setCreatingTemplate(false);
      }
    }, L("generated.deepTestTemplateFailed"));
  };

  const runReplay = () => {
    if (!engagementId || !replayForm.template_id) return;
    runAction(async () => {
      setReplaying(true);
      try {
        const result = await api.webTrafficReplay(engagementId, {
          actor_id: "operator",
          template_id: replayForm.template_id,
          ...(replayForm.method ? { method: replayForm.method } : {}),
          ...(replayForm.body_override ? { body_override: replayForm.body_override } : {}),
        });
        setToolResult(result as Record<string, unknown>);
      } finally {
        setReplaying(false);
      }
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
      setIntruding(true);
      try {
        const result = await api.webTrafficIntruderRun(engagementId, {
          actor_id: "operator",
          template_id: intruderForm.template_id,
          insertion_point: intruderForm.insertion_point.trim(),
          payloads,
          ...(intruderForm.regex ? { match_conditions: { regex: intruderForm.regex } } : {}),
        });
        setToolResult(result as Record<string, unknown>);
        setRefreshToken((value) => value + 1);
      } finally {
        setIntruding(false);
      }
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
      setRefreshToken((value) => value + 1);
    }, L("generated.deepTestSteeringFailed"));
  };

  const ignoreLearning = (recommendationId: string) => {
    if (!engagementId) return;
    runAction(async () => {
      await api.ignoreLearningRecommendation(engagementId, recommendationId);
      setRefreshToken((value) => value + 1);
    }, L("generated.deepTestIgnoreLearningFailed"));
  };

  const generateLearning = () => {
    if (!engagementId) return;
    runAction(async () => {
      setGeneratingLearning(true);
      try {
        await api.learningGenerate(engagementId, "operator");
        setRefreshToken((value) => value + 1);
      } finally {
        setGeneratingLearning(false);
      }
    }, L("generated.deepTestGenerateLearningFailed"));
  };

  const bySource = usage.by_source || {};
  const usageEntries = Object.entries(bySource);
  const nodes = (graph.nodes || []) as GraphNode[];
  const edges = (graph.edges || []) as GraphEdge[];
  const llm = analytics?.llm_usage;
  const spanTurnById = new Map((spans.turns || []).map((turn) => [turn.span_id, turn.label]));

  const templateOptions = templates.map((template) => ({
    value: template.template_id,
    label: `${template.method} ${template.url}`,
  }));

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.deepTestEyebrow")}
        title={L("nav.deeptest")}
        description={L("generated.deepTestDescription")}
        metrics={[
          { value: String(channels.length), label: L("generated.deepTestMetricsChannels") },
          { value: String(canaries.length), label: L("generated.deepTestMetricsCanaries") },
          { value: String(exchanges.length), label: L("generated.deepTestMetricsExchanges") },
          { value: String(intruderRuns.length), label: L("generated.deepTestMetricsIntruderRuns") },
          { value: String(nodes.length), label: L("generated.deepTestMetricsGraphNodes") },
          { value: String(llm?.total_tokens || 0), label: L("generated.deepTestTotalTokens") },
        ]}
        actions={
          <Button icon={<ReloadOutlined />} loading={loading} onClick={() => setRefreshToken((value) => value + 1)}>
            {L("generated.refresh")}
          </Button>
        }
      />

      {loadError ? (
        <Alert
          type="error"
          showIcon
          className="panel span-12"
          title={L("generated.deepTestLoadFailed")}
          description={loadError}
          action={
            <Button size="small" onClick={() => setRefreshToken((value) => value + 1)}>
              {L("generated.retry")}
            </Button>
          }
        />
      ) : null}

      {channels.length === 0 &&
      canaries.length === 0 &&
      exchanges.length === 0 &&
      nodes.length === 0 &&
      (learning.recommendations || []).length === 0 ? (
        <Alert
          type="info"
          showIcon
          className="panel span-12"
          title={L("generated.deepTestEmptyTitle")}
          description={L("generated.deepTestEmptyHint")}
        />
      ) : null}

      <Panel title={L("generated.deepTestTrafficTools")} eyebrow={L("generated.deepTestTrafficToolsEyebrow")} span="span-8">
        <div className="deeptest-tool-grid">
          <section className="deeptest-tool">
            <h4>{L("generated.deepTestCreateTemplate")}</h4>
            <p className="muted">{L("generated.deepTestCreateTemplateHint")}</p>
            <Space direction="vertical" style={{ width: "100%" }}>
              <Select
                value={templateForm.method}
                onChange={(method) => setTemplateForm((value) => ({ ...value, method }))}
                options={["GET", "POST", "PUT", "PATCH", "DELETE"].map((item) => ({ value: item, label: item }))}
              />
              <Input
                placeholder={L("generated.deepTestUrlPlaceholder")}
                value={templateForm.url}
                onChange={(event) => setTemplateForm((value) => ({ ...value, url: event.target.value }))}
              />
              <Input
                placeholder={L("generated.deepTestBodyPlaceholder")}
                value={templateForm.body}
                onChange={(event) => setTemplateForm((value) => ({ ...value, body: event.target.value }))}
              />
              <Button type="primary" loading={creatingTemplate} onClick={createTemplate}>
                {L("generated.deepTestCreateTemplate")}
              </Button>
            </Space>
          </section>

          <section className="deeptest-tool">
            <h4>{L("generated.deepTestReplay")}</h4>
            <p className="muted">{L("generated.deepTestReplayHint")}</p>
            <Space direction="vertical" style={{ width: "100%" }}>
              <Select
                placeholder={L("generated.deepTestTemplatePlaceholder")}
                value={replayForm.template_id || undefined}
                onChange={(template_id) => setReplayForm((value) => ({ ...value, template_id }))}
                options={templateOptions}
                allowClear
              />
              <Input
                placeholder={L("generated.deepTestMethodOverridePlaceholder")}
                value={replayForm.method}
                onChange={(event) => setReplayForm((value) => ({ ...value, method: event.target.value }))}
              />
              <Input
                placeholder={L("generated.deepTestBodyOverridePlaceholder")}
                value={replayForm.body_override}
                onChange={(event) => setReplayForm((value) => ({ ...value, body_override: event.target.value }))}
              />
              <Button loading={replaying} onClick={runReplay}>
                {L("generated.deepTestReplay")}
              </Button>
            </Space>
          </section>

          <section className="deeptest-tool">
            <h4>{L("generated.deepTestIntruder")}</h4>
            <p className="muted">{L("generated.deepTestIntruderHint")}</p>
            <Space direction="vertical" style={{ width: "100%" }}>
              <Select
                placeholder={L("generated.deepTestTemplatePlaceholder")}
                value={intruderForm.template_id || undefined}
                onChange={(template_id) => setIntruderForm((value) => ({ ...value, template_id }))}
                options={templateOptions}
                allowClear
              />
              <Input
                placeholder={L("generated.deepTestInsertionPointPlaceholder")}
                value={intruderForm.insertion_point}
                onChange={(event) => setIntruderForm((value) => ({ ...value, insertion_point: event.target.value }))}
              />
              <Input
                placeholder={L("generated.deepTestRegexPlaceholder")}
                value={intruderForm.regex}
                onChange={(event) => setIntruderForm((value) => ({ ...value, regex: event.target.value }))}
              />
              <Input.TextArea
                rows={2}
                placeholder={L("generated.deepTestPayloadsPlaceholder")}
                value={intruderForm.payloads}
                onChange={(event) => setIntruderForm((value) => ({ ...value, payloads: event.target.value }))}
              />
              <Button type="primary" loading={intruding} onClick={runIntruder}>
                {L("generated.deepTestRunIntruder")}
              </Button>
            </Space>
          </section>
        </div>
        {toolResult ? (
          <details className="deeptest-result" open>
            <summary>{L("generated.deepTestToolResult")}</summary>
            <pre className="tool-result-preview">{JSON.stringify(toolResult, null, 2).slice(0, 4000)}</pre>
          </details>
        ) : null}
      </Panel>

      <Panel title={L("generated.deepTestChannelState")} eyebrow={L("generated.deepTestSteerHint")} span="span-4">
        <div className="panel-actions-stack">
          <Input
            placeholder={L("generated.deepTestSteerChannelPlaceholder")}
            value={steerChannel}
            onChange={(event) => setSteerChannel(event.target.value)}
          />
          <Select
            value={steerVerdict}
            onChange={setSteerVerdict}
            options={[
              { value: "unresolved", label: L("generated.deepTestVerdictUnresolved") },
              { value: "confirmed", label: L("generated.deepTestVerdictConfirmed") },
              { value: "refuted", label: L("generated.deepTestVerdictRefuted") },
              { value: "deferred", label: L("generated.deepTestVerdictDeferred") },
            ]}
          />
          <Input
            placeholder={L("generated.deepTestNextActionPlaceholder")}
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
          <div className="product-scroll-list compact">
            {channels.slice((channelPage - 1) * CHANNEL_PAGE_SIZE, channelPage * CHANNEL_PAGE_SIZE).map((channel) => (
              <div className="task-row-card" key={channel.channel_id}>
                <div>
                  <div className="data-card-label">{channel.label || channel.channel_id}</div>
                  <div className="muted">
                    {L("generated.deepTestChannelSummary", {
                      attempts: channel.attempt_count ?? 0,
                      failure: channel.dominant_failure_mode || "-",
                      group: channel.correlation_group || "-",
                    })}
                  </div>
                  {channel.next_action ? <div className="muted">{channel.next_action}</div> : null}
                </div>
                <div className="deeptest-tags">
                  <Tag>{channel.kind}</Tag>
                  <Tag color={statusColor(channel.status)}>{statusLabel(channel.status, L)}</Tag>
                  <Tag>{channel.verdict ? L(`generated.deepTestVerdict${capitalize(channel.verdict)}`) : "-"}</Tag>
                  <Tag>{channel.difficulty?.tractability || "-"}</Tag>
                </div>
              </div>
            ))}
          </div>
        )}
        {channels.length > CHANNEL_PAGE_SIZE ? (
          <Pagination
            current={channelPage}
            pageSize={CHANNEL_PAGE_SIZE}
            total={channels.length}
            onChange={setChannelPage}
            showSizeChanger={false}
            size="small"
          />
        ) : null}
      </Panel>

      <Panel title={L("generated.deepTestCanaries")} span="span-4">
        {canaries.length === 0 ? (
          <Empty>{L("generated.deepTestNoCanaries")}</Empty>
        ) : (
          <div className="product-scroll-list compact">
            {canaries.map((canary) => (
              <div className="task-row-card" key={canary.canary_id}>
                <div>
                  <div className="data-card-label">{canary.target}</div>
                  <div className="muted">
                    {L("generated.deepTestSeenChannels", { channels: canary.seen_channels?.join(", ") || "-" })}
                  </div>
                </div>
                <div className="deeptest-tags">
                  <Tag color={statusColor(canary.status)}>{statusLabel(canary.status, L)}</Tag>
                  <Tag>{canary.kind}</Tag>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title={L("generated.deepTestGraph")} eyebrow={L("generated.deepTestGraphHint")} span="span-4">
        <div className="muted">
          {L("generated.deepTestGraphSummary", { nodes: nodes.length, edges: edges.length })}
        </div>
        {nodes.length === 0 ? (
          <Empty>{L("generated.deepTestNoGraph")}</Empty>
        ) : (
          <div className="graph-shell">
            <ChannelGraphSvg nodes={nodes} edges={edges} />
          </div>
        )}
      </Panel>

      <Panel title={L("generated.deepTestLlmUsage")} eyebrow={L("generated.deepTestLlmUsageHint")} span="span-4">
        {!llm || llm.model_call_count === 0 ? (
          <Empty>{L("generated.deepTestNoLlmUsage")}</Empty>
        ) : (
          <>
            <div className="metric-grid">
              <Tag color="blue">
                {L("generated.deepTestModelCalls")}: {llm.model_call_count}
              </Tag>
              <Tag color="purple">
                {L("generated.deepTestTotalTokens")}: {llm.total_tokens}
              </Tag>
              <Tag>
                {L("generated.deepTestPromptTokens")}: {llm.prompt_tokens}
              </Tag>
              <Tag>
                {L("generated.deepTestCompletionTokens")}: {llm.completion_tokens}
              </Tag>
              <Tag color={llm.failed_calls ? "red" : "default"}>
                {L("generated.deepTestFailedCalls")}: {llm.failed_calls}
              </Tag>
            </div>
            {llm.by_provider?.length ? (
              <div className="table-shell compact-table">
                <table>
                  <thead>
                    <tr>
                      <th>{L("generated.deepTestRoute")}</th>
                      <th>{L("generated.deepTestCalls")}</th>
                      <th>{L("generated.deepTestTotalTokens")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {llm.by_provider.slice(0, 8).map((row) => (
                      <tr key={row.route || row.worker_kind || "unknown"}>
                        <td>{row.route || row.worker_kind}</td>
                        <td>{row.model_call_count}</td>
                        <td>{row.total_tokens}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
            {analytics?.tool_costs?.length ? (
              <h4>{L("generated.deepTestToolCosts")}</h4>
            ) : null}
            {analytics?.tool_costs?.length ? (
              <div className="table-shell compact-table">
                <table>
                  <thead>
                    <tr>
                      <th>{L("generated.deepTestToolId")}</th>
                      <th>{L("generated.deepTestCalls")}</th>
                      <th>{L("generated.deepTestToolAvgMs")}</th>
                      <th>{L("generated.deepTestToolSuccessRate")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analytics.tool_costs.slice(0, 10).map((row) => (
                      <tr key={row.tool_id}>
                        <td>{row.tool_id}</td>
                        <td>{row.call_count}</td>
                        <td>{row.avg_duration_ms}</td>
                        <td>{Math.round(row.success_rate * 100)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
            <h4>{L("generated.deepTestUsage")}</h4>
            {usageEntries.length === 0 ? (
              <Empty>{L("generated.deepTestNoUsage")}</Empty>
            ) : (
              <div className="metric-grid">
                {usageEntries.map(([source, count]) => (
                  <Tag key={source} color="blue">
                    {source}: {count}
                  </Tag>
                ))}
              </div>
            )}
          </>
        )}
      </Panel>

      {governanceMessage ? (
        <Alert
          type="success"
          showIcon
          className="panel span-12"
          message={governanceMessage}
          onClose={() => setGovernanceMessage("")}
        />
      ) : null}

      <Panel title={L("generated.deepTestSpanTree")} eyebrow={L("generated.deepTestSpanTreeHint")} span="span-7">
        {!spans.tools?.length ? (
          <Empty>{L("generated.deepTestNoSpans")}</Empty>
        ) : (
          <>
            <div className="metric-grid">
              <Tag color="blue">{spans.runs?.length || 0} runs</Tag>
              <Tag color="cyan">{spans.executions?.length || 0} executions</Tag>
              <Tag color="geekblue">{spans.turns?.length || 0} turns</Tag>
              <Tag color="purple">{spans.tools?.length || 0} tools</Tag>
            </div>
            <div className="table-shell compact-table" style={{ marginTop: 10 }}>
              <table>
                <thead>
                  <tr>
                    <th>{L("generated.deepTestSpanLabel")}</th>
                    <th>{L("generated.deepTestSpanTurn")}</th>
                    <th>{L("generated.deepTestSpanStatus")}</th>
                    <th>ms</th>
                  </tr>
                </thead>
                <tbody>
                  {spans.tools
                    .slice(-40)
                    .reverse()
                    .map((tool) => {
                      const turnLabel = spanTurnById.get(tool.parent_id) || "-";
                      return (
                        <tr key={tool.span_id}>
                          <td>{tool.label}</td>
                          <td>{turnLabel}</td>
                          <td>{tool.status || "-"}</td>
                          <td>{tool.metadata?.duration_ms ?? "-"}</td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Panel>

      <Panel title={L("generated.deepTestPlaybookRegression")} eyebrow={L("generated.deepTestPlaybookRegressionHint")} span="span-5">
        <h4>{L("generated.deepTestPlaybooks")}</h4>
        {playbooks.length === 0 ? (
          <Empty>{L("generated.deepTestNoPlaybooks")}</Empty>
        ) : (
          <Space direction="vertical" style={{ width: "100%" }}>
            {playbooks.map((playbook) => (
              <Space key={playbook.playbook_id} wrap>
                <Tag color="blue">{playbook.name}</Tag>
                <Button
                  size="small"
                  onClick={() =>
                    runAction(async () => {
                      await api.runPlaybook(playbook.playbook_id, {
                        engagement_id: engagementId,
                        context: { url: engagementId },
                        actor_id: "operator",
                      });
                      setGovernanceMessage(`Playbook ${playbook.name} started`);
                    }, "Run playbook")
                  }
                >
                  {L("generated.deepTestRunPlaybook")}
                </Button>
              </Space>
            ))}
          </Space>
        )}
        <h4 style={{ marginTop: 12 }}>{L("generated.deepTestRegression")}</h4>
        {regressionCases.length === 0 ? (
          <Empty>{L("generated.deepTestNoRegression")}</Empty>
        ) : (
          <Space direction="vertical" style={{ width: "100%" }}>
            {regressionCases.map((caseRow) => (
              <Space key={caseRow.case_id} wrap>
                <Tag>{caseRow.name}</Tag>
                <Button
                  size="small"
                  onClick={() =>
                    runAction(async () => {
                      const result = await api.runRegression({
                        case_id: caseRow.case_id,
                        engagement_id: engagementId,
                        actor_id: "operator",
                      });
                      setGovernanceMessage(
                        `Regression ${caseRow.case_id}: ${JSON.stringify((result as { evaluation?: { passed?: boolean; missing?: string[] } }).evaluation || {})}`,
                      );
                    }, "Run regression")
                  }
                >
                  {L("generated.deepTestRunRegression")}
                </Button>
              </Space>
            ))}
          </Space>
        )}
      </Panel>

      <Panel title={L("generated.deepTestTraffic")} span="span-7">
        <h4>{L("generated.deepTestExchanges")}</h4>
        {exchanges.length === 0 ? (
          <Empty>{L("generated.deepTestNoExchanges")}</Empty>
        ) : (
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("generated.deepTestColumnTool")}</th>
                  <th>{L("generated.deepTestColumnUrl")}</th>
                  <th>{L("generated.deepTestColumnStatus")}</th>
                </tr>
              </thead>
              <tbody>
                {exchanges.slice((exchangePage - 1) * EXCHANGE_PAGE_SIZE, exchangePage * EXCHANGE_PAGE_SIZE).map((exchange) => (
                  <tr key={exchange.exchange_id}>
                    <td>{exchange.tool_id}</td>
                    <td>{exchange.url}</td>
                    <td>{exchange.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {exchanges.length > EXCHANGE_PAGE_SIZE ? (
          <Pagination
            current={exchangePage}
            pageSize={EXCHANGE_PAGE_SIZE}
            total={exchanges.length}
            onChange={setExchangePage}
            showSizeChanger={false}
            size="small"
          />
        ) : null}

        <h4>{L("generated.deepTestTemplates")}</h4>
        {templates.length === 0 ? (
          <Empty>{L("generated.deepTestNoTemplates")}</Empty>
        ) : (
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("generated.deepTestColumnMethod")}</th>
                  <th>{L("generated.deepTestColumnUrl")}</th>
                </tr>
              </thead>
              <tbody>
                {templates.slice((templatePage - 1) * TEMPLATE_PAGE_SIZE, templatePage * TEMPLATE_PAGE_SIZE).map((template) => (
                  <tr key={template.template_id}>
                    <td>{template.method}</td>
                    <td>{template.url}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {templates.length > TEMPLATE_PAGE_SIZE ? (
          <Pagination
            current={templatePage}
            pageSize={TEMPLATE_PAGE_SIZE}
            total={templates.length}
            onChange={setTemplatePage}
            showSizeChanger={false}
            size="small"
          />
        ) : null}

        <h4>{L("generated.deepTestIntruderRuns")}</h4>
        {intruderRuns.length === 0 ? (
          <Empty>{L("generated.deepTestNoIntruderRuns")}</Empty>
        ) : (
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("generated.deepTestColumnMethod")}</th>
                  <th>{L("generated.deepTestColumnInsertion")}</th>
                  <th>{L("generated.deepTestColumnMatched")}</th>
                </tr>
              </thead>
              <tbody>
                {intruderRuns.slice((intruderPage - 1) * INTRUDER_PAGE_SIZE, intruderPage * INTRUDER_PAGE_SIZE).map((run) => (
                  <tr key={run.run_id}>
                    <td>{run.run_id}</td>
                    <td>{run.insertion_point}</td>
                    <td>{run.results?.filter((item) => item.matched).length || 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {intruderRuns.length > INTRUDER_PAGE_SIZE ? (
          <Pagination
            current={intruderPage}
            pageSize={INTRUDER_PAGE_SIZE}
            total={intruderRuns.length}
            onChange={setIntruderPage}
            showSizeChanger={false}
            size="small"
          />
        ) : null}
      </Panel>

      <Panel title={L("generated.deepTestLearning")} span="span-5">
        <div className="panel-actions-stack">
          <Button loading={generatingLearning} onClick={generateLearning}>
            {L("generated.deepTestGenerateLearning")}
          </Button>
        </div>
        {(learning.recommendations || []).length === 0 ? (
          <Empty>{L("generated.deepTestNoLearning")}</Empty>
        ) : (
          <div className="product-scroll-list compact">
            {(learning.recommendations || []).map((recommendation) => (
              <div className="task-row-card" key={recommendation.recommendation_id}>
                <div>
                  <div className="data-card-label">
                    <Tag color="orange">{recommendation.failure_mode}</Tag>
                    <Tag>{L("generated.deepTestChannelsCount", { count: recommendation.channel_count })}</Tag>
                  </div>
                  <div className="muted">
                    {L("generated.deepTestSuggestedSkills", {
                      skills: recommendation.suggested_skill_ids?.join(", ") || "-",
                    })}
                  </div>
                </div>
                <Button size="small" onClick={() => ignoreLearning(recommendation.recommendation_id)}>
                  {L("generated.deepTestIgnoreLearning")}
                </Button>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </>
  );
}

function capitalize(value: string): string {
  return value ? value.charAt(0).toUpperCase() + value.slice(1) : value;
}

function ChannelGraphSvg({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const byKind: Record<string, GraphNode[]> = {};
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
    <svg width="780" height={height} className="graph-svg" role="img" aria-label="Channel graph">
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

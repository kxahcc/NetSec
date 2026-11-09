import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import cytoscape from "cytoscape";
import { Alert, Button, Input, Pagination, Select, Space, Tag, Tooltip, Typography } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import { Empty, Panel } from "../../components/ui";
import type { Mission } from "../../types";
import { WorkspaceOverview } from "../../components/product-workspace";
import { api } from "../../api";
import { DeepTestAnalytics } from "./DeepTestAnalytics";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import {
  failureCategoryLabel,
  nextActionLabel as runtimeNextActionLabel,
  statusLabel as runtimeStatusLabel,
  toolLabel,
} from "../../components/agent-conversation-labels";
import { channelKindLabel, isPlatformLoopNote, tractabilityLabel } from "../../product/run-vocabulary";
import { formatTimestamp } from "../../product/time-format";
import { formatCount } from "../../product/number-format";
import "./deeptest.css";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

type ChannelRow = {
  channel_id: string;
  label?: string;
  kind?: string;
  status?: string;
  verdict?: string;
  /**
   * The channel's own attempt rows.  The list endpoint serializes the journal entry, which
   * carries the attempts themselves; the count the card shows is their length.  The card read
   * a `attempt_count` field the entry does not have (only the ranked summary block computes
   * one), so every channel read "尝试 0 次" while the journal held real attempts -- measured
   * on r25: 5, 1, 1, ... across sixteen channels, all displayed as 0.
   */
  attempts?: unknown[];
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
export type LlmUsageRow = {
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
export type ToolCostRow = {
  tool_id: string;
  call_count: number;
  completed: number;
  failed: number;
  total_duration_ms: number;
  avg_duration_ms: number;
  success_rate: number;
  worker_kinds?: string[];
};
type SpanRow = {
  span_id: string;
  kind: string;
  label: string;
  parent_id: string;
  status: string;
  metadata?: { duration_ms?: number; tool_id?: string };
};
export type LlmUsage = {
  model_call_count: number;
  completed_calls: number;
  failed_calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  duration_ms: number;
  estimated_cost_usd?: number;
  cached_prompt_tokens?: number;
  uncached_prompt_tokens?: number;
  by_provider?: LlmUsageRow[];
  by_worker_kind?: LlmUsageRow[];
  by_model?: unknown[];
  by_day?: unknown[];
  by_hour?: unknown[];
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

const MAX_CHANNEL_LABEL_CHARS = 120;
const OPERATOR_NODE_ID = /^operator\.[a-z0-9_.]+/i;
const HANDOFF_RUN_ID = /handoff_[0-9a-f]{8,}/i;

/**
 * Channel rows are keyed by whatever identity the projection could derive:
 * a target URL, a candidate finding, or - when a tool action is not bound to
 * any target - the owning Host run / runtime task.  Raw runtime task ids are
 * internal coordinates, so they are replaced with a readable label and kept
 * available through the element title for audit.
 */
function channelDisplayLabel(channel: ChannelRow, L: Localizer): string {
  const raw = String(channel.label || channel.channel_id || "").trim();
  if (!raw) return "-";
  if (/^https?:\/\//i.test(raw)) {
    return raw.length > MAX_CHANNEL_LABEL_CHARS ? `${raw.slice(0, MAX_CHANNEL_LABEL_CHARS)}…` : raw;
  }
  if (OPERATOR_NODE_ID.test(raw)) return L("generated.deepTestChannelInternalTask");
  if (HANDOFF_RUN_ID.test(raw)) return L("generated.deepTestChannelHostRun");
  return raw.length > MAX_CHANNEL_LABEL_CHARS ? `${raw.slice(0, MAX_CHANNEL_LABEL_CHARS)}…` : raw;
}

/**
 * Built-in playbooks and regression cases keep English names in their config
 * files; the console shows a localized label for the known ids and falls back
 * to the configured name for operator-added entries.
 */
function playbookDisplayName(playbookId: string, fallback: string, L: Localizer): string {
  const key = `deepTest.playbook.${playbookId}`;
  const label = L(key);
  return label && label !== key ? label : fallback || playbookId;
}

function regressionCaseDisplayName(caseId: string, fallback: string, L: Localizer): string {
  const key = `deepTest.regression.${caseId}`;
  const label = L(key);
  return label && label !== key ? label : fallback || caseId;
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
  selectedMissionId,
  missions,
  onSelectMission,
  onSelectEngagement,
}: {
  L: Localizer;
  engagementId: string | null;
  runAction: RunAction;
  selectedMissionId: string;
  missions: Mission[];
  onSelectMission: (mission: { mission_id: string; mission_type: string; title: string; engagement_id?: string; primary_conversation_id?: string }) => void;
  onSelectEngagement: (engagementId: string) => void;
}) {
  const [channels, setChannels] = useState<ChannelRow[]>([]);
  const [canaries, setCanaries] = useState<CanaryRow[]>([]);
  const [exchanges, setExchanges] = useState<ExchangeRow[]>([]);
  const [templates, setTemplates] = useState<{ template_id: string; method: string; url: string }[]>([]);
  const [intruderRuns, setIntruderRuns] = useState<IntruderRunRow[]>([]);
  const [graph, setGraph] = useState<{ nodes?: unknown[]; edges?: unknown[] }>({});
  const [learning, setLearning] = useState<{
    recommendations?: { recommendation_id: string; failure_mode: string; channel_count: number; suggested_skill_ids: string[] }[];
  }>({});
  const [analytics, setAnalytics] = useState<{ llm_usage?: LlmUsage; tool_costs?: ToolCostRow[] } | null>(null);
  const [analyticsStage, setAnalyticsStage] = useState<"all" | "stage1_asm" | "stage2_host">("all");
  const [analyticsLoading, setAnalyticsLoading] = useState(false);
  const selectedMission = missions.find((mission) => mission.mission_id === selectedMissionId) || null;
  useEffect(() => {
    if (!selectedMission) {
      setAnalyticsStage("all");
      return;
    }
    setAnalyticsStage(selectedMission.mission_type === "host_pentest" ? "stage2_host" : "stage1_asm");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedMission?.mission_id]);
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
  const [proofChannels, setProofChannels] = useState<string[]>([]);
  const [judgementEvents, setJudgementEvents] = useState<{ created_at?: string; tool_id?: string; summary?: string }[]>([]);


  const refresh = useCallback(
    async (initial = false) => {
      if (!engagementId) return;
      if (initial) setLoading(true);
      try {
        const hostMissionId = selectedMission?.mission_type === "host_pentest" ? selectedMissionId : "";
        const [channelPayload, canaryPayload, exchangePayload, templatePayload, intruderPayload, graphPayload, learningPayload, analyticsPayload, spansPayload] =
          await Promise.all([
            api.channelJournal(engagementId, hostMissionId),
            api.canaries(engagementId),
            api.webTrafficExchanges(engagementId),
            api.webTrafficTemplates(engagementId),
            api.webTrafficIntruderRuns(engagementId),
            api.channelGraph(engagementId, hostMissionId),
            api.learningRecommendations(engagementId),
            api.engagementAnalytics(engagementId, analyticsStage),
            api.engagementSpans(engagementId),
          ]);
        setChannels((channelPayload as { entries?: ChannelRow[] })?.entries || []);
        setCanaries((canaryPayload as { canaries?: CanaryRow[] })?.canaries || []);
        setExchanges((exchangePayload as { exchanges?: ExchangeRow[] })?.exchanges || []);
        setTemplates((templatePayload as { templates?: { template_id: string; method: string; url: string }[] })?.templates || []);
        setIntruderRuns((intruderPayload as { runs?: IntruderRunRow[] })?.runs || []);
        setGraph((graphPayload as { nodes?: unknown[]; edges?: unknown[] }) || {});
        setLearning((learningPayload as typeof learning) || {});
        setAnalytics((analyticsPayload as { llm_usage?: LlmUsage }) || null);
        setSpans((spansPayload as { runs?: SpanRow[]; executions?: SpanRow[]; turns?: SpanRow[]; tools?: SpanRow[] }) || {});
        setLoadError("");
      } catch (error) {
        setLoadError(error instanceof Error ? error.message : String(error));
      } finally {
        if (initial) setLoading(false);
      }
    },
    [engagementId, analyticsStage, selectedMission?.mission_type, selectedMissionId],
  );

  useEffect(() => {
    setAnalyticsLoading(true);
    void refresh(true).finally(() => setAnalyticsLoading(false));
  }, [refresh, refreshToken]);
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const [playbooksPayload, regressionPayload] = await Promise.all([
          api.playbooks(),
          api.regression(),
        ]);
        if (cancelled) return;
        setPlaybooks((playbooksPayload as { playbooks?: { playbook_id: string; name: string; steps: unknown[] }[] })?.playbooks || []);
        setRegressionCases((regressionPayload as { cases?: { case_id: string; name: string; target: string }[] })?.cases || []);
      } catch {
        // Static playbook/regression catalog is optional and must not block the workbench.
      }
    })();
    return () => { cancelled = true; };
  }, []);
  useEffect(() => {
    if (!engagementId) return;
    let cancelled = false;
    void (async () => {
      try {
        const engs = (await api.listEngagements()) as { engagements?: { engagement_id: string; scope_snapshot?: { proof_channels?: string[] } }[] };
        const eng = engs.engagements?.find((item) => item.engagement_id === engagementId);
        if (!cancelled) setProofChannels(eng?.scope_snapshot?.proof_channels || []);
        const payload = (await api.engagementEvents(engagementId, "")) as { events?: { created_at?: string; event_type?: string; payload?: { tool_id?: string; summary?: string; command?: unknown } }[] };
        const keywords = ["outbound service attack", "successfully performed", "upload", "proof", "judgement"];
        const rows = (payload.events || [])
          .filter((event) => event.event_type?.startsWith("agent_runtime.tool_call"))
          .map((event) => {
            const p = event.payload || {};
            const text = `${p.tool_id || ""} ${p.summary || ""} ${Array.isArray(p.command) ? p.command.join(" ") : p.command || ""}`.toLowerCase();
            return { created_at: event.created_at, tool_id: p.tool_id, summary: p.summary, hit: keywords.some((k) => text.includes(k)) };
          })
          .filter((row) => row.hit)
          .slice(-8);
        if (!cancelled) setJudgementEvents(rows);
      } catch {
        // judgement card is best-effort
      }
    })();
    return () => { cancelled = true; };
  }, [engagementId, refreshToken]);

  useEffect(() => {
    const timer = window.setInterval(() => void refresh(false), 15000);
    const onFocus = () => {
      if (document.visibilityState === "visible") {
        setRefreshToken((value) => value + 1);
      }
    };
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

  const nodes = (graph.nodes || []) as GraphNode[];
  const edges = (graph.edges || []) as GraphEdge[];
  const llm = analytics?.llm_usage;
  // The control plane labels a turn node "turn 3" -- a sentence it composed for itself.  The
  // node carries its own `turn_index`, so the words are the console's.
  const spanTurnById = new Map(
    (spans.turns || []).map((turn) => {
      const index = (turn.metadata as { turn_index?: number } | undefined)?.turn_index;
      return [
        turn.span_id,
        typeof index === "number"
          ? L("channel.turn", { value1: index })
          : String(turn.label || "-"),
      ];
    }),
  );

  const templateOptions = templates.map((template) => ({
    value: template.template_id,
    label: `${template.method} ${template.url}`,
  }));

  const stageKinds: Record<string, string[]> = {
    stage1_asm: ["passive_recon", "dns_ownership", "web_surface", "technology_waf", "safe_validation", "attack_correlator"],
    stage2_host: ["host_pentest", "supervisor", "subagent"],
  };
  const filteredLlm = useMemo<LlmUsage | undefined>(() => {
    const base = analytics?.llm_usage;
    if (!base || analyticsStage === "all") return base;
    const kinds = stageKinds[analyticsStage] || [];
    const rows = (base.by_worker_kind || []).filter((row) => kinds.includes(String(row.worker_kind || "")));
    const sum = (key: string) => rows.reduce((acc, row) => acc + Number((row as Record<string, unknown>)[key] || 0), 0);
    const filterRows = (list: unknown[] | undefined): unknown[] =>
      (list || []).filter((row) =>
        (((row as Record<string, unknown>).worker_kinds as string[] | undefined) || []).some((kind) => kinds.includes(kind)),
      );
    return {
      ...base,
      model_call_count: sum("model_call_count"),
      completed_calls: sum("completed_calls"),
      failed_calls: sum("failed_calls"),
      prompt_tokens: sum("prompt_tokens"),
      completion_tokens: sum("completion_tokens"),
      total_tokens: sum("total_tokens"),
      cached_prompt_tokens: sum("cached_prompt_tokens"),
      uncached_prompt_tokens: sum("uncached_prompt_tokens"),
      duration_ms: sum("duration_ms"),
      estimated_cost_usd: sum("estimated_cost_usd"),
      by_worker_kind: rows,
      by_model: filterRows(base.by_model),
      by_provider: filterRows(base.by_provider),
      by_day: filterRows(base.by_day),
      by_hour: filterRows(base.by_hour),
    } as LlmUsage;
  }, [analytics, analyticsStage]);
  const filteredToolCosts = useMemo(() => {
    const costs = analytics?.tool_costs || [];
    if (analyticsStage === "all") return costs;
    const kinds = stageKinds[analyticsStage] || [];
    return costs.filter((row) => (row.worker_kinds || []).some((kind) => kinds.includes(kind)));
  }, [analytics, analyticsStage]);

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
          // The panel below prints the same fact through the same formatter; the row used a
          // bare String() and the two readings of one number disagreed on the same page.
          { value: formatCount(llm?.total_tokens || 0), label: L("generated.deepTestTotalTokens") },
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

      <TaskScopeSwitcher
        selectedMissionId={selectedMissionId}
        onSelectMission={onSelectMission}
        selectedEngagementId={engagementId ?? undefined}
        onSelectEngagement={onSelectEngagement}
      />

      <Panel title={L("generated.deepTestJudgement")} eyebrow={L("deepTest.eyebrow.judgement")} span="span-12">
        <p className="muted">{L("generated.deepTestJudgementHint")}</p>
        {proofChannels.length === 0 && judgementEvents.length === 0 ? (
          <Typography.Text type="secondary">{L("generated.deepTestNoJudgement")}</Typography.Text>
        ) : (
          <Space orientation="vertical" size={8} style={{ width: "100%" }}>
            {proofChannels.length > 0 && (
              <Space wrap>
                <span className="muted">{L("generated.proofChannels")}</span>
                {proofChannels.map((channel) => <Tag color="green" key={channel}>{channel}</Tag>)}
              </Space>
            )}
            {judgementEvents.map((row, index) => (
              <div key={`${row.created_at}-${index}`} className="soft-result-card" style={{ padding: "0.55rem 0.7rem" }}>
                <Space size={8} wrap>
                  {row.created_at ? (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>{formatTimestamp(row.created_at)}</Typography.Text>
                  ) : null}
                  {row.tool_id ? <Tag title={row.tool_id}>{toolLabel(row.tool_id, L)}</Tag> : null}
                  <Typography.Text style={{ fontSize: 13 }}>{row.summary || "-"}</Typography.Text>
                </Space>
              </div>
            ))}
          </Space>
        )}
      </Panel>
      <Panel title={L("generated.deepTestAnalyticsTitle")} eyebrow={L("deepTest.eyebrow.analytics")} span="span-12">
        <p className="muted">{L("generated.deepTestAnalyticsHint")}</p>
        <DeepTestAnalytics L={L} llm={filteredLlm} toolCosts={filteredToolCosts} />
      </Panel>

      <Panel title={L("generated.deepTestTrafficTools")} eyebrow={L("deepTest.eyebrow.workbench")} span="span-8">
        <p className="muted">{L("deepTest.workflow")}</p>
        {channels.length === 0 && exchanges.length === 0 ? (
          <Alert
            type="info"
            showIcon
            style={{ marginBottom: 12 }}
            message={L("generated.deepTestStage2GuideTitle")}
            description={L("generated.deepTestStage2GuideDetail")}
          />
        ) : null}
        <div className="deeptest-tool-grid">
          <section className="deeptest-tool">
            <h3>{L("generated.deepTestCreateTemplate")}</h3>
            <p className="muted">{L("generated.deepTestCreateTemplateHint")}</p>
            <Space orientation="vertical" style={{ width: "100%" }}>
              <label className="deeptest-field">
                <span>{L("deepTest.field.method")}</span>
                <Select
                  value={templateForm.method}
                  onChange={(method) => setTemplateForm((value) => ({ ...value, method }))}
                  options={["GET", "POST", "PUT", "PATCH", "DELETE"].map((item) => ({ value: item, label: item }))}
                />
              </label>
              <label className="deeptest-field">
                <span>{L("deepTest.field.url")}</span>
                <Input
                  placeholder={L("generated.deepTestUrlPlaceholder")}
                  value={templateForm.url}
                  onChange={(event) => setTemplateForm((value) => ({ ...value, url: event.target.value }))}
                />
              </label>
              <label className="deeptest-field">
                <span>{L("deepTest.field.body")}</span>
                <Input
                  placeholder={L("generated.deepTestBodyPlaceholder")}
                  value={templateForm.body}
                  onChange={(event) => setTemplateForm((value) => ({ ...value, body: event.target.value }))}
                />
              </label>
              <Button type="primary" loading={creatingTemplate} onClick={createTemplate}>
                {L("generated.deepTestCreateTemplate")}
              </Button>
            </Space>
          </section>

          <section className="deeptest-tool">
            <h3>{L("generated.deepTestReplay")}</h3>
            <p className="muted">{L("generated.deepTestReplayHint")}</p>
            <Space orientation="vertical" style={{ width: "100%" }}>
              <label className="deeptest-field">
                <span>{L("generated.deepTestTemplatePlaceholder")}</span>
                <Select
                  placeholder={L("generated.deepTestTemplatePlaceholder")}
                  value={replayForm.template_id || undefined}
                  onChange={(template_id) => setReplayForm((value) => ({ ...value, template_id }))}
                  options={templateOptions}
                  allowClear
                />
              </label>
              <label className="deeptest-field">
                <span>{L("generated.deepTestMethodOverridePlaceholder")}</span>
                <Input
                  placeholder={L("generated.deepTestMethodOverridePlaceholder")}
                  value={replayForm.method}
                  onChange={(event) => setReplayForm((value) => ({ ...value, method: event.target.value }))}
                />
              </label>
              <label className="deeptest-field">
                <span>{L("generated.deepTestBodyOverridePlaceholder")}</span>
                <Input
                  placeholder={L("generated.deepTestBodyOverridePlaceholder")}
                  value={replayForm.body_override}
                  onChange={(event) => setReplayForm((value) => ({ ...value, body_override: event.target.value }))}
                />
              </label>
              <Button loading={replaying} onClick={runReplay}>
                {L("generated.deepTestReplay")}
              </Button>
            </Space>
          </section>

          <section className="deeptest-tool">
            <h3>{L("generated.deepTestIntruder")}</h3>
            <p className="muted">{L("generated.deepTestIntruderHint")}</p>
            <Space orientation="vertical" style={{ width: "100%" }}>
              <label className="deeptest-field">
                <span>{L("generated.deepTestTemplatePlaceholder")}</span>
                <Select
                  placeholder={L("generated.deepTestTemplatePlaceholder")}
                  value={intruderForm.template_id || undefined}
                  onChange={(template_id) => setIntruderForm((value) => ({ ...value, template_id }))}
                  options={templateOptions}
                  allowClear
                />
              </label>
              <label className="deeptest-field">
                <span>{L("deepTest.field.insertionPoint")}</span>
                <Input
                  placeholder={L("generated.deepTestInsertionPointPlaceholder")}
                  value={intruderForm.insertion_point}
                  onChange={(event) => setIntruderForm((value) => ({ ...value, insertion_point: event.target.value }))}
                />
              </label>
              <label className="deeptest-field">
                <span>{L("deepTest.field.payloads")}</span>
                <Input.TextArea
                  rows={2}
                  placeholder={L("generated.deepTestPayloadsPlaceholder")}
                  value={intruderForm.payloads}
                  onChange={(event) => setIntruderForm((value) => ({ ...value, payloads: event.target.value }))}
                />
              </label>
              <label className="deeptest-field">
                <span>{L("deepTest.field.regex")}</span>
                <Input
                  placeholder={L("generated.deepTestRegexPlaceholder")}
                  value={intruderForm.regex}
                  onChange={(event) => setIntruderForm((value) => ({ ...value, regex: event.target.value }))}
                />
              </label>
              <Button type="primary" loading={intruding} onClick={runIntruder}>
                {L("generated.deepTestRunIntruder")}
              </Button>
            </Space>
          </section>
        </div>
        {toolResult ? (
          <details className="deeptest-result">
            <summary>{L("generated.deepTestToolResult")}</summary>
            <pre className="tool-result-preview">{JSON.stringify(toolResult, null, 2).slice(0, 4000)}</pre>
          </details>
        ) : null}
      </Panel>

      <Panel title={L("generated.deepTestChannelState")} eyebrow={L("deepTest.eyebrow.steer")} span="span-4">
        <p className="muted">{L("deepTest.hint.channelSteer")}</p>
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
                  <div
                    className="data-card-label"
                    title={String(channel.label || channel.channel_id || "")}
                  >
                    {channelDisplayLabel(channel, L)}
                  </div>
                  <div className="muted">
                    {L("generated.deepTestChannelSummary", {
                      attempts: channel.attempts?.length ?? 0,
                      failure: failureCategoryLabel(channel.dominant_failure_mode || "-", L),
                      // The group is a value, not a vocabulary token: it is the shared
                      // host/technology the channels were correlated on, so it is shown
                      // as recorded rather than re-spaced into a phrase.
                      group: String(channel.correlation_group || "-"),
                    })}
                  </div>
                  {/* The runtime's own loop note is a fact about the run, not about this
                      channel; the card's subject is one channel, so it says nothing here
                      (the status tag beside it already says the channel is in progress). */}
                  {channel.next_action && !isPlatformLoopNote(channel.next_action) ? (
                    <div className="muted">{runtimeNextActionLabel(channel.next_action, L)}</div>
                  ) : null}
                </div>
                <div className="deeptest-tags">
                  <Tag>{channelKindLabel(L, channel.kind || "")}</Tag>
                  <Tag color={statusColor(channel.status)}>{statusLabel(channel.status, L)}</Tag>
                  <Tag>{channel.verdict ? L(`generated.deepTestVerdict${capitalize(channel.verdict)}`) : "-"}</Tag>
                  <Tag>{tractabilityLabel(L, channel.difficulty?.tractability || "")}</Tag>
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
                  <Tag>{toolLabel(canary.kind, L)}</Tag>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel title={L("generated.deepTestGraph")} eyebrow={L("deepTest.eyebrow.graph")} span="span-8">
        <p className="muted">{L("generated.deepTestGraphHint")}</p>
        <div className="muted">
          {L("generated.deepTestGraphSummary", { nodes: nodes.length, edges: edges.length })}
        </div>
        {nodes.length === 0 ? (
          <Empty>{L("generated.deepTestNoGraph")}</Empty>
        ) : edges.length === 0 ? (
          // A graph whose nodes have no relations is a cloud of dots: it shows that
          // something exists and nothing about how anything connects, which is worse than
          // saying so.  The channel list above is the honest picture of that run.
          <Empty>{L("deepTest.graph.noRelations")}</Empty>
        ) : (
          <div className="deeptest-graph-shell">
            <ChannelGraph nodes={nodes} edges={edges} />
          </div>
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

      <Panel title={L("generated.deepTestSpanTree")} eyebrow={L("deepTest.eyebrow.spans")} span="span-7">
        <p className="muted">{L("generated.deepTestSpanTreeHint")}</p>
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
                          <td title={tool.label}>{toolLabel(tool.label, L)}</td>
                          <td>{turnLabel}</td>
                          <td>{runtimeStatusLabel(tool.status, L)}</td>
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

      <Panel title={L("generated.deepTestPlaybookRegression")} eyebrow={L("deepTest.eyebrow.playbook")} span="span-5">
        <p className="muted">{L("deepTest.hint.playbook")}</p>
        <h3>{L("generated.deepTestPlaybooks")}</h3>
        {playbooks.length === 0 ? (
          <Empty>{L("generated.deepTestNoPlaybooks")}</Empty>
        ) : (
          <Space orientation="vertical" style={{ width: "100%" }}>
            {playbooks.map((playbook) => (
              <Space key={playbook.playbook_id} wrap>
                <Tag color="blue" title={playbook.playbook_id}>
                  {playbookDisplayName(playbook.playbook_id, playbook.name, L)}
                </Tag>
                <Button
                  size="small"
                  onClick={() =>
                    runAction(async () => {
                      await api.runPlaybook(playbook.playbook_id, {
                        engagement_id: engagementId,
                        context: { url: engagementId },
                        actor_id: "operator",
                      });
                      setGovernanceMessage(
                        L("deepTest.playbookStarted", {
                          name: playbookDisplayName(playbook.playbook_id, playbook.name, L),
                        }),
                      );
                    }, L("generated.deepTestRunPlaybook"))
                  }
                >
                  {L("generated.deepTestRunPlaybook")}
                </Button>
              </Space>
            ))}
          </Space>
        )}
        <h3>{L("generated.deepTestRegression")}</h3>
        {regressionCases.length === 0 ? (
          <Empty>{L("generated.deepTestNoRegression")}</Empty>
        ) : (
          <Space orientation="vertical" style={{ width: "100%" }}>
            {regressionCases.map((caseRow) => (
              <Space key={caseRow.case_id} wrap>
                <Tag title={caseRow.case_id}>{regressionCaseDisplayName(caseRow.case_id, caseRow.name, L)}</Tag>
                <Button
                  size="small"
                  onClick={() =>
                    runAction(async () => {
                      const result = await api.runRegression({
                        case_id: caseRow.case_id,
                        engagement_id: engagementId,
                        actor_id: "operator",
                      });
                      const evaluation =
                        (result as { evaluation?: { passed?: boolean; missing?: string[] } }).evaluation || {};
                      const name = regressionCaseDisplayName(caseRow.case_id, caseRow.name, L);
                      setGovernanceMessage(
                        evaluation.passed
                          ? L("deepTest.regressionPassed", { name })
                          : L("deepTest.regressionFailed", {
                              name,
                              count: (evaluation.missing || []).length,
                            }),
                      );
                    }, L("generated.deepTestRunRegression"))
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
        <h3>{L("generated.deepTestExchanges")}</h3>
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
                    <td title={exchange.tool_id}>{toolLabel(exchange.tool_id, L)}</td>
                    <td>{exchange.url}</td>
                    <td>{runtimeStatusLabel(exchange.status, L)}</td>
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

        <h3>{L("generated.deepTestTemplates")}</h3>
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

        <h3>{L("generated.deepTestIntruderRuns")}</h3>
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
                    <td>
                      <Tooltip
                        title={`${L("generated.deepTestRunId")}: ${run.run_id}\n${L("generated.deepTestTemplateId")}: ${run.template_id}`}
                      >
                        <span>{L("generated.deepTestIntruderRun")}</span>
                      </Tooltip>
                    </td>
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
                    <Tag color="orange" title={recommendation.failure_mode}>
                      {failureCategoryLabel(recommendation.failure_mode, L)}
                    </Tag>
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

/**
 * A node label short enough to read under a dot.
 *
 * Channel nodes are labelled with full URLs (`http://host:port/path/file.php`); printed
 * under every dot they overlap into noise.  The short form keeps the identifying tail
 * (host and last path segment) and the full value stays available as the node's tooltip.
 */
function shortNodeLabel(label: string): string {
  const raw = String(label || "").trim();
  if (!raw) return "";
  const withoutScheme = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const [host, ...rest] = withoutScheme.split("/");
  const tail = rest.filter(Boolean).slice(-1)[0] || "";
  const short = tail ? `${host}/…/${tail}` : host;
  return short.length > 42 ? `${short.slice(0, 39)}…` : short;
}

function ChannelGraph({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const graphRef = useRef<cytoscape.Core | null>(null);
  /**
   * Labels are the part that turns a graph into a wall of text: sixteen channel names under
   * sixteen dots at once is unreadable at any zoom that fits them all.  A small graph can
   * afford them; a larger one names the shared target hub and shows a name when the operator
   * points at a node (the full label is in the tooltip either way).
   */
  const labelEveryNode = nodes.length <= 8;
  const elements = useMemo(
    () => [
      ...nodes.map((node) => ({
        data: {
          id: node.id,
          // A full URL under every dot is unreadable at any zoom that fits the graph; the
          // short form names the node and the full value stays in the node's tooltip.
          label: shortNodeLabel(node.label || node.id),
          full: node.label || node.id,
          kind: node.kind || "",
        },
      })),
      ...edges.map((edge, index) => ({
        data: {
          id: `edge-${index}`,
          source: edge.source,
          target: edge.target,
          kind: edge.kind || "",
        },
      })),
    ],
    [nodes, edges],
  );

  useEffect(() => {
    if (!containerRef.current) return;
    graphRef.current?.destroy();
    const graph = cytoscape({
      container: containerRef.current,
      elements,
      minZoom: 0.2,
      maxZoom: 2.5,
      wheelSensitivity: 0.15,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "#1677ff",
            "border-color": "#ffffff",
            "border-width": 2,
            color: "#172033",
            label: labelEveryNode ? "data(label)" : "",
            "font-size": 10,
            "text-background-color": "#ffffff",
            "text-background-opacity": 0.88,
            "text-background-padding": "3px",
            "text-margin-y": 8,
            "text-valign": "bottom",
            // Below this the label is a smudge rather than a name; zooming in brings it back.
            "min-zoomed-font-size": 8,
            width: 30,
            height: 30,
          },
        },
        // Pointing at a node names it, whatever the zoom.
        { selector: "node.hovered", style: { label: "data(label)", "font-size": 11, "z-index": 20 } },
        { selector: 'node[kind = "channel"]', style: { "background-color": "#1677ff" } },
        { selector: 'node[kind = "chain"]', style: { "background-color": "#722ed1", shape: "round-rectangle" } },
        { selector: 'node[kind = "agent"]', style: { "background-color": "#13a8a8" } },
        // A shared-target hub: a group the run recorded, drawn as one labelled node so the
        // channels that belong to it read as a star instead of a clique.
        {
          selector: 'node[kind = "group"]',
          style: {
            "background-color": "#8c8c8c",
            shape: "diamond",
            width: 22,
            height: 22,
            "font-weight": "bold",
            // The hub is the one node whose name is worth reading at any size: it is what the
            // channels were correlated on.
            label: "data(label)",
            "font-size": 11,
          },
        },
        {
          selector: "edge",
          style: {
            // #cbd5e1 at 1.5px rendered as a hairline nobody could see on white; the graph
            // read as a cloud of dots with no relations at all.
            width: 2,
            "line-color": "#94a3b8",
            "target-arrow-color": "#94a3b8",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            "line-style": "solid",
          },
        },
        { selector: 'edge[kind = "evidence_link"]', style: { "line-style": "dashed" } },
        { selector: ":selected", style: { "border-color": "#111827", "border-width": 3, "line-color": "#111827" } },
      ],
      layout: {
        name: "cose",
        animate: false,
        fit: true,
        padding: 40,
        nodeRepulsion: () => 8000,
        idealEdgeLength: () => 120,
      },
    });
    graphRef.current = graph;
    // Name the node the operator is pointing at, and keep the label while the pointer is on
    // it.  Fading a node changes its style, so it carries a class rather than an inline style.
    let hovered: cytoscape.NodeSingular | null = null;
    graph.on("mouseover", "node", (event) => {
      hovered = event.target as cytoscape.NodeSingular;
      hovered.addClass("hovered");
    });
    graph.on("mouseout", "node", () => {
      hovered?.removeClass("hovered");
      hovered = null;
    });

    /**
     * ``fit`` frames the graph once, when it is built, and ``resize`` only resizes the canvas
     * -- it keeps the zoom the graph was fitted at.  So a later change to the panel's size
     * (a window resize, the sidebar) leaves the graph framed for the old box.  Refitting on
     * resize is what keeps the framing true; once the operator has zoomed or panned, their
     * view is theirs to keep.
     *
     * Measured on r25 (2026-09-21) while checking whether the *first* frame was mis-sized: it
     * was not.  ``zoom`` was 0.888 and the fit arithmetic for the rendered canvas gives the
     * same number -- ``min(767/587, 340/383) = 0.888``.  The graph is framed by its height,
     * because a seventeen-node star is about as wide as it is tall while this panel is twice
     * as wide as it is high; the empty space either side is the aspect ratio, not a stale fit.
     */
    let operatorAdjusted = false;
    graph.on("userzoom userpan", () => {
      operatorAdjusted = true;
    });
    const refit = () => {
      graph.resize();
      if (!operatorAdjusted) graph.fit(undefined, 40);
    };
    refit();
    const frame = requestAnimationFrame(refit);
    const observer = new ResizeObserver(refit);
    observer.observe(containerRef.current);
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
      graph.destroy();
    };
  }, [elements]);

  return <div ref={containerRef} style={{ height: 420, width: "100%" }} role="img" aria-label="Channel graph" />;
}

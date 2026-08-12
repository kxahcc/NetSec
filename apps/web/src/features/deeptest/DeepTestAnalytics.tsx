import { useMemo, useState } from "react";
import { Select, Space, Tag } from "antd";

import type { LlmUsage, ToolCostRow } from "./DeepTestPage";

type DeepTestAnalyticsProps = {
  L: (key: string, params?: Record<string, string | number>) => string;
  llm?: LlmUsage;
  toolCosts?: ToolCostRow[];
};

type LlmMetric = "calls" | "tokens" | "cost" | "duration";
type ToolMetric = "calls" | "avg_ms" | "success";

export function DeepTestAnalytics({ L, llm, toolCosts }: DeepTestAnalyticsProps) {
  const [llmMetric, setLlmMetric] = useState<LlmMetric>("tokens");
  const [toolMetric, setToolMetric] = useState<ToolMetric>("calls");
  const [modelFilter, setModelFilter] = useState("all");

  const providers = useMemo(() => llm?.by_provider || [], [llm]);
  const filteredProviders = useMemo(
    () => (modelFilter === "all" ? providers : providers.filter((row) => (row.route || "") === modelFilter)),
    [providers, modelFilter],
  );
  const workerKinds = llm?.by_worker_kind || [];

  const llmValue = (row: { model_call_count: number; total_tokens: number; duration_ms: number; estimated_cost_usd?: number }) => {
    if (llmMetric === "calls") return row.model_call_count;
    if (llmMetric === "cost") return Number(row.estimated_cost_usd || 0);
    if (llmMetric === "duration") return row.duration_ms / 1000;
    return row.total_tokens;
  };
  const toolValue = (row: ToolCostRow) => {
    if (toolMetric === "avg_ms") return row.avg_duration_ms;
    if (toolMetric === "success") return row.success_rate * 100;
    return row.call_count;
  };
  const maxLlm = Math.max(1, ...filteredProviders.map(llmValue));
  const maxTools = Math.max(1, ...(toolCosts || []).map(toolValue));
  const maxKind = Math.max(1, ...workerKinds.map((row) => row.total_tokens));

  const llmMetricOptions = [
    { value: "calls", label: L("generated.deepTestMetricCalls") },
    { value: "tokens", label: L("generated.deepTestMetricTokens") },
    { value: "cost", label: L("generated.deepTestMetricCost") },
    { value: "duration", label: L("generated.deepTestMetricDuration") },
  ];
  const toolMetricOptions = [
    { value: "calls", label: L("generated.deepTestMetricCalls") },
    { value: "avg_ms", label: L("generated.deepTestToolAvgMs") },
    { value: "success", label: L("generated.deepTestToolSuccessRate") },
  ];

  return (
    <div className="deeptest-analytics">
      <div className="metric-grid">
        <Tag color="blue">{L("generated.deepTestModelCalls")}: {llm?.model_call_count || 0}</Tag>
        <Tag color="purple">{L("generated.deepTestTotalTokens")}: {llm?.total_tokens || 0}</Tag>
        <Tag color="gold">${Number(llm?.estimated_cost_usd || 0).toFixed(4)}</Tag>
        <Tag color="cyan">{L("generated.deepTestToolCallsTotal")}: {toolCosts?.reduce((sum, row) => sum + row.call_count, 0) || 0}</Tag>
        <Tag color={llm?.failed_calls ? "red" : "default"}>{L("generated.deepTestFailedCalls")}: {llm?.failed_calls || 0}</Tag>
      </div>

      <Space wrap style={{ margin: "10px 0" }}>
        <Select
          value={modelFilter}
          onChange={setModelFilter}
          options={[
            { value: "all", label: L("generated.deepTestAllModels") },
            ...providers.map((row) => ({ value: row.route || row.worker_kind || "unknown", label: row.route || row.worker_kind })),
          ]}
          style={{ width: 220 }}
        />
        <Select value={llmMetric} onChange={setLlmMetric} options={llmMetricOptions} style={{ width: 130 }} />
        <Select value={toolMetric} onChange={setToolMetric} options={toolMetricOptions} style={{ width: 140 }} />
      </Space>

      <div className="analytics-grid">
        <section className="panel analytics-chart">
          <h4>{L("generated.deepTestModelUsageChart")}</h4>
          {filteredProviders.length === 0 ? (
            <p className="muted">{L("generated.deepTestNoLlmUsage")}</p>
          ) : (
            <div className="bar-list">
              {filteredProviders.slice(0, 8).map((row) => {
                const value = llmValue(row);
                const pct = Math.max(2, Math.round((value / maxLlm) * 100));
                return (
                  <div className="bar-row" key={row.route || row.worker_kind || "unknown"}>
                    <span className="bar-label">{row.route || row.worker_kind}</span>
                    <div className="bar-track">
                      <div className="bar-fill model-bar" style={{ width: `${pct}%` }} />
                    </div>
                    <span className="bar-value">{llmMetric === "cost" ? `$${value.toFixed(4)}` : Math.round(value)}</span>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="panel analytics-chart">
          <h4>{L("generated.deepTestToolUsageChart")}</h4>
          {(toolCosts || []).length === 0 ? (
            <p className="muted">{L("generated.deepTestNoToolStats")}</p>
          ) : (
            <div className="bar-list">
              {(toolCosts || []).slice(0, 10).map((row) => {
                const value = toolValue(row);
                const pct = Math.max(2, Math.round((value / maxTools) * 100));
                return (
                  <div className="bar-row" key={row.tool_id}>
                    <span className="bar-label">{row.tool_id}</span>
                    <div className="bar-track">
                      <div className="bar-fill tool-bar" style={{ width: `${pct}%` }} />
                    </div>
                    <span className="bar-value">{toolMetric === "success" ? `${Math.round(value)}%` : Math.round(value)}</span>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="panel analytics-chart">
          <h4>{L("generated.deepTestWorkerKindChart")}</h4>
          {workerKinds.length === 0 ? (
            <p className="muted">{L("generated.deepTestNoLlmUsage")}</p>
          ) : (
            <div className="bar-list">
              {workerKinds.slice(0, 8).map((row) => {
                const pct = Math.max(2, Math.round((row.total_tokens / maxKind) * 100));
                return (
                  <div className="bar-row" key={row.worker_kind || "unknown"}>
                    <span className="bar-label">{row.worker_kind}</span>
                    <div className="bar-track">
                      <div className="bar-fill kind-bar" style={{ width: `${pct}%` }} />
                    </div>
                    <span className="bar-value">{row.total_tokens}</span>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

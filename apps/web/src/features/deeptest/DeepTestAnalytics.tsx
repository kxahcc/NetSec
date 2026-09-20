import { useMemo, useState } from "react";
import { Card, Col, Flex, Progress, Row, Segmented, Select, Statistic, Table, Tabs, Tooltip } from "antd";
import type { ColumnsType } from "antd/es/table";

import type { LlmUsage, ToolCostRow } from "./DeepTestPage";
import { toolLabel, workerLabel } from "../../components/agent-conversation-labels";
import { formatCount } from "../../product/number-format";

type DeepTestAnalyticsProps = {
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
  llm?: LlmUsage;
  toolCosts?: ToolCostRow[];
};

type LlmMetric = "calls" | "tokens" | "cost" | "duration";
type ToolMetric = "calls" | "avg_ms" | "success";
type TimeMode = "day" | "hour";

type ModelRow = {
  model: string;
  provider: string;
  model_call_count: number;
  completed_calls: number;
  failed_calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  cached_prompt_tokens?: number;
  uncached_prompt_tokens?: number;
  cache_hit_rate?: number;
  duration_ms: number;
  estimated_cost_usd?: number;
};

type PeriodRow = {
  period: string;
  model_call_count: number;
  completed_calls: number;
  failed_calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  cached_prompt_tokens?: number;
  uncached_prompt_tokens?: number;
  duration_ms: number;
  estimated_cost_usd?: number;
};

type WorkerRow = {
  worker_kind: string;
  total_tokens: number;
  model_call_count: number;
};

function modelLabel(route: string | undefined): string {
  if (!route) return "unknown";
  const parts = route.split("/");
  return parts[parts.length - 1] || route;
}

function hitRate(row: { cached_prompt_tokens?: number; uncached_prompt_tokens?: number }): number | null {
  const cached = Number(row.cached_prompt_tokens || 0);
  const uncached = Number(row.uncached_prompt_tokens || 0);
  if (cached + uncached === 0) return null;
  return cached / (cached + uncached);
}

function barPercent(value: number, max: number): number {
  return Math.max(1, Math.min(100, Math.round((value / Math.max(1, max)) * 100)));
}

export function DeepTestAnalytics({ L, llm, toolCosts }: DeepTestAnalyticsProps) {
  const [llmMetric, setLlmMetric] = useState<LlmMetric>("tokens");
  const [toolMetric, setToolMetric] = useState<ToolMetric>("calls");
  const [timeMode, setTimeMode] = useState<TimeMode>("day");
  const [modelFilter, setModelFilter] = useState("all");

  const models = useMemo<ModelRow[]>(() => (llm?.by_model as ModelRow[] | undefined) || [], [llm]);
  const workerKinds = (llm?.by_worker_kind as WorkerRow[] | undefined) || [];
  const days = (llm?.by_day as PeriodRow[] | undefined) || [];
  const hours = (llm?.by_hour as PeriodRow[] | undefined) || [];
  const periods = timeMode === "day" ? days.slice(-14) : hours.slice(-24);

  const filteredModels = useMemo(
    () => (modelFilter === "all" ? models : models.filter((row) => row.model === modelFilter)),
    [models, modelFilter],
  );

  const llmMetricTitle = (L: (key: string, params?: Record<string, string | number | boolean>) => string): string => {
    if (llmMetric === "calls") return L("generated.deepTestMetricCalls");
    if (llmMetric === "cost") return L("generated.deepTestMetricCost");
    if (llmMetric === "duration") return L("generated.deepTestMetricDuration");
    return L("generated.deepTestMetricTokens");
  };

  const llmValue = (row: ModelRow): number => {
    if (llmMetric === "calls") return row.model_call_count;
    if (llmMetric === "cost") return Number(row.estimated_cost_usd || 0);
    if (llmMetric === "duration") return row.duration_ms / 1000;
    return row.total_tokens;
  };
  const toolValue = (row: ToolCostRow): number => {
    if (toolMetric === "avg_ms") return row.avg_duration_ms;
    if (toolMetric === "success") return row.success_rate * 100;
    return row.call_count;
  };
  const maxModel = Math.max(1, ...filteredModels.map(llmValue));
  const maxTool = Math.max(
    1,
    ...(toolCosts || []).map((row) =>
      toolMetric === "avg_ms" ? row.avg_duration_ms : toolMetric === "success" ? row.success_rate * 100 : row.call_count,
    ),
  );
  const maxPeriod = Math.max(1, ...periods.map((row) => Number(row.total_tokens || 0)));
  const maxKind = Math.max(1, ...workerKinds.map((row) => row.total_tokens));

  const modelColumns: ColumnsType<ModelRow> = [
    {
      title: L("generated.deepTestModelName"),
      dataIndex: "model",
      render: (value: string, row) => (
        <Tooltip title={`${row.provider}/${value}`}>
          <span style={{ fontWeight: 500 }}>{modelLabel(value)}</span>
        </Tooltip>
      ),
    },
    { title: L("generated.deepTestCalls"), dataIndex: "model_call_count", width: 90 },
    {
      title: llmMetricTitle(L),
      dataIndex: llmMetric === "calls" ? "model_call_count" : "total_tokens",
      render: (_value: number, row) => {
        const value = llmValue(row);
        const suffix = llmMetric === "cost" ? " USD" : llmMetric === "duration" ? " s" : "";
        return (
          <Tooltip title={`${formatCount(Math.round(value))}${suffix}`}>
            <Progress percent={barPercent(value, maxModel)} showInfo={false} strokeColor="#1677ff" />
          </Tooltip>
        );
      },
    },
    {
      title: L("generated.deepTestCacheHitRate"),
      width: 120,
      render: (_value, row) => {
        const rate = hitRate(row);
        return rate === null ? (
          <Tooltip title={L("generated.deepTestNoCacheMeasurementsRow")}>
            <span>N/A</span>
          </Tooltip>
        ) : (
          `${Math.round(rate * 100)}%`
        );
      },
    },
  ];

  const toolColumns: ColumnsType<ToolCostRow> = [
    { title: L("generated.deepTestToolId"), dataIndex: "tool_id", render: (value: string) => <Tooltip title={value}><span>{toolLabel(value, L)}</span></Tooltip> },
    { title: L("generated.deepTestCalls"), dataIndex: "call_count", width: 90 },
    {
      title: L("generated.deepTestToolMetricValue"),
      dataIndex: "tool_id",
      render: (_value, row) => {
        const value = toolValue(row);
        const suffix = toolMetric === "success" ? "%" : toolMetric === "avg_ms" ? " ms" : "";
        return (
          <Tooltip title={`${Math.round(value * 100) / 100}${suffix}`}>
            <Progress percent={barPercent(value, maxTool)} showInfo={false} strokeColor="#722ed1" />
          </Tooltip>
        );
      },
    },
    { title: L("generated.deepTestToolAvgMs"), dataIndex: "avg_duration_ms", width: 110, render: (value: number) => Math.round(value) },
    { title: L("generated.deepTestToolSuccessRate"), dataIndex: "success_rate", width: 110, render: (value: number) => `${Math.round(value * 100)}%` },
  ];

  const periodColumns: ColumnsType<PeriodRow> = [
    { title: L("generated.deepTestPeriod"), dataIndex: "period", width: 170 },
    { title: L("generated.deepTestCalls"), dataIndex: "model_call_count", width: 90 },
    {
      title: L("generated.deepTestMetricTokens"),
      dataIndex: "total_tokens",
      render: (value: number) => (
        <Tooltip title={`${formatCount(value)} tokens`}>
          <Progress percent={barPercent(value, maxPeriod)} showInfo={false} strokeColor="#13c2c2" />
        </Tooltip>
      ),
    },
    {
      title: L("generated.deepTestCacheHitRate"),
      width: 110,
      render: (_value, row) => {
        const rate = hitRate(row);
        return rate === null ? (
          <Tooltip title={L("generated.deepTestNoCacheMeasurementsPeriod")}>
            <span>N/A</span>
          </Tooltip>
        ) : (
          `${Math.round(rate * 100)}%`
        );
      },
    },
    { title: L("generated.deepTestMetricCost"), width: 110, render: (_value, row) => `$${Number(row.estimated_cost_usd || 0).toFixed(4)}` },
  ];

  const kindColumns: ColumnsType<WorkerRow> = [
    { title: L("generated.deepTestWorkerKind"), dataIndex: "worker_kind", width: 200, render: (value: string) => workerLabel(value, L) },
    { title: L("generated.deepTestCalls"), dataIndex: "model_call_count", width: 90 },
    {
      title: L("generated.deepTestMetricTokens"),
      dataIndex: "total_tokens",
      render: (value: number) => <Progress percent={barPercent(value, maxKind)} showInfo={false} strokeColor="#fa8c16" />,
    },
  ];

  const cached = Number(llm?.cached_prompt_tokens || 0);
  const uncached = Number(llm?.uncached_prompt_tokens || 0);
  const hasCalls = Number(llm?.model_call_count || 0) > 0;
  const cacheRate = cached + uncached > 0 ? cached / (cached + uncached) : hasCalls ? 0 : null;
  const toolCallsTotal = (toolCosts || []).reduce((sum, row) => sum + row.call_count, 0);
  const modelOptions = [
    { value: "all", label: L("generated.deepTestAllModels") },
    ...models.map((row) => ({ value: row.model, label: modelLabel(row.model) })),
  ];

  const kpis = [
    { title: L("generated.deepTestModelCalls"), value: llm?.model_call_count || 0 },
    { title: L("generated.deepTestTotalTokens"), value: llm?.total_tokens || 0 },
    { title: L("generated.deepTestMetricCost"), value: Number(llm?.estimated_cost_usd || 0).toFixed(4), prefix: "$" },
    { title: L("generated.deepTestToolCallsTotal"), value: toolCallsTotal },
    {
      title: L("generated.deepTestCacheHitRate"),
      value: cacheRate === null ? "N/A" : Math.round(cacheRate * 100),
      suffix: cacheRate === null ? "" : "%",
    },
    {
      title: L("generated.deepTestFailedCalls"),
      value: llm?.failed_calls || 0,
      valueStyle: (llm?.failed_calls || 0) ? { color: "#cf1322" } : undefined,
    },
  ];

  return (
    <div className="deeptest-analytics">
      <Row gutter={[12, 12]}>
        {kpis.map((kpi) => (
          <Col key={kpi.title} span={4}>
            <Card size="small">
              <Statistic title={kpi.title} value={kpi.value as number} prefix={kpi.prefix} suffix={kpi.suffix} valueStyle={kpi.valueStyle} />
            </Card>
          </Col>
        ))}
      </Row>

      <Tabs
        style={{ marginTop: 12 }}
        items={[
          {
            key: "models",
            label: L("generated.deepTestModelUsageChart"),
            children: (
              <Flex vertical gap={12}>
                <Flex justify="space-between" align="center" wrap gap={12}>
                  <Select
                    showSearch
                    optionFilterProp="label"
                    value={modelFilter}
                    onChange={setModelFilter}
                    options={modelOptions}
                    style={{ width: 240 }}
                    placeholder={L("generated.deepTestAllModels")}
                  />
                  <Segmented
                    value={llmMetric}
                    onChange={(value) => setLlmMetric(value as LlmMetric)}
                    options={[
                      { value: "calls", label: L("generated.deepTestMetricCalls") },
                      { value: "tokens", label: L("generated.deepTestMetricTokens") },
                      { value: "cost", label: L("generated.deepTestMetricCost") },
                      { value: "duration", label: L("generated.deepTestMetricDuration") },
                    ]}
                  />
                </Flex>
                <Table<ModelRow> rowKey="model" size="small" pagination={{ pageSize: 8, showSizeChanger: false }} columns={modelColumns} dataSource={filteredModels} />
              </Flex>
            ),
          },
          {
            key: "tools",
            label: L("generated.deepTestToolUsageChart"),
            children: (
              <Flex vertical gap={12}>
                <Flex justify="flex-end" align="center">
                  <Segmented
                    value={toolMetric}
                    onChange={(value) => setToolMetric(value as ToolMetric)}
                    options={[
                      { value: "calls", label: L("generated.deepTestMetricCalls") },
                      { value: "avg_ms", label: L("generated.deepTestToolAvgMs") },
                      { value: "success", label: L("generated.deepTestToolSuccessRate") },
                    ]}
                  />
                </Flex>
                <Table<ToolCostRow> rowKey="tool_id" size="small" pagination={{ pageSize: 8, showSizeChanger: false }} columns={toolColumns} dataSource={(toolCosts || []).slice(0, 16)} />
              </Flex>
            ),
          },
          {
            key: "period",
            label: L("generated.deepTestPeriodChart"),
            children: (
              <Flex vertical gap={12}>
                <Flex justify="flex-end" align="center">
                  <Segmented
                    value={timeMode}
                    onChange={(value) => setTimeMode(value as TimeMode)}
                    options={[
                      { value: "day", label: L("generated.deepTestByDay") },
                      { value: "hour", label: L("generated.deepTestByHour") },
                    ]}
                  />
                </Flex>
                <Table<PeriodRow> rowKey="period" size="small" pagination={{ pageSize: 8, showSizeChanger: false }} columns={periodColumns} dataSource={periods} />
              </Flex>
            ),
          },
          {
            key: "kinds",
            label: L("generated.deepTestWorkerKindChart"),
            children: <Table<WorkerRow> rowKey="worker_kind" size="small" pagination={{ pageSize: 8, showSizeChanger: false }} columns={kindColumns} dataSource={workerKinds} />,
          },
        ]}
      />
    </div>
  );
}

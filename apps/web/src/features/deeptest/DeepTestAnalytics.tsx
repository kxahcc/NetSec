import { useMemo, useState } from "react";
import { Card, Col, Progress, Row, Segmented, Select, Space, Statistic, Table, Tabs, Tooltip } from "antd";
import type { ColumnsType } from "antd/es/table";

import type { LlmUsage, ToolCostRow } from "./DeepTestPage";

type DeepTestAnalyticsProps = {
  L: (key: string, params?: Record<string, string | number>) => string;
  llm?: LlmUsage;
  toolCosts?: ToolCostRow[];
};

type LlmMetric = "calls" | "tokens" | "cost" | "duration";
type ToolMetric = "calls" | "avg_ms" | "success";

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

function hitRate(row: { cached_prompt_tokens?: number; uncached_prompt_tokens?: number }): number {
  const cached = Number(row.cached_prompt_tokens || 0);
  const uncached = Number(row.uncached_prompt_tokens || 0);
  if (cached + uncached === 0) return 0;
  return cached / (cached + uncached);
}

function barPercent(value: number, max: number): number {
  return Math.max(1, Math.min(100, Math.round((value / Math.max(1, max)) * 100)));
}

export function DeepTestAnalytics({ L, llm, toolCosts }: DeepTestAnalyticsProps) {
  const [llmMetric, setLlmMetric] = useState<LlmMetric>("tokens");
  const [toolMetric, setToolMetric] = useState<ToolMetric>("calls");
  const [modelFilter, setModelFilter] = useState("all");

  const models = useMemo<ModelRow[]>(() => (llm?.by_model as ModelRow[] | undefined) || [], [llm]);
  const workerKinds = (llm?.by_worker_kind as WorkerRow[] | undefined) || [];
  const days = (llm?.by_day as PeriodRow[] | undefined) || [];
  const hours = (llm?.by_hour as PeriodRow[] | undefined) || [];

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

  const filteredModels = useMemo(
    () => (modelFilter === "all" ? models : models.filter((row) => row.model === modelFilter)),
    [models, modelFilter],
  );
  const maxModel = Math.max(1, ...filteredModels.map(llmValue));
  const maxTool = Math.max(1, ...(toolCosts || []).map((row) => (toolMetric === "avg_ms" ? row.avg_duration_ms : toolMetric === "success" ? row.success_rate * 100 : row.call_count)));
  const maxDay = Math.max(1, ...days.map((row) => Number(row.total_tokens || 0)));
  const maxHour = Math.max(1, ...hours.map((row) => Number(row.total_tokens || 0)));

  const modelColumns: ColumnsType<ModelRow> = [
    {
      title: L("generated.deepTestModelName"),
      dataIndex: "model",
      render: (value: string, row) => (
        <Tooltip title={`${row.provider}/${value}`}>
          <span style={{ fontWeight: 500 }}>{value}</span>
        </Tooltip>
      ),
    },
    { title: L("generated.deepTestCalls"), dataIndex: "model_call_count", width: 90 },
    {
      title: L("generated.deepTestMetricTokens"),
      dataIndex: "total_tokens",
      width: 260,
      render: (_value: number, row) => {
        const value = llmValue(row);
        const suffix = llmMetric === "cost" ? " USD" : llmMetric === "duration" ? " s" : "";
        return (
        <Tooltip title={`${Math.round(value).toLocaleString()}${suffix}`}>
          <Progress percent={barPercent(value, maxModel)} showInfo={false} strokeColor="#1677ff" />
        </Tooltip>
        );
      },
    },
    {
      title: L("generated.deepTestCacheHitRate"),
      width: 120,
      render: (_value, row) => `${Math.round(hitRate(row) * 100)}%`,
    },
    {
      title: L("generated.deepTestMetricCost"),
      width: 110,
      render: (_value, row) => `$${Number(row.estimated_cost_usd || 0).toFixed(4)}`,
    },
  ];

  const toolColumns: ColumnsType<ToolCostRow> = [
    {
      title: L("generated.deepTestToolId"),
      dataIndex: "tool_id",
      render: (value: string) => <Tooltip title={value}><span>{value}</span></Tooltip>,
    },
    { title: L("generated.deepTestCalls"), dataIndex: "call_count", width: 90 },
    {
      title: L("generated.deepTestToolMetricValue"),
      dataIndex: "tool_id",
      width: 260,
      render: (_value, row) => {
        const value = toolValue(row);
        const suffix = toolMetric === "success" ? "%" : toolMetric === "avg_ms" ? " ms" : "";
        return (
          <Tooltip title={`${value}${suffix}`}>
            <Progress percent={barPercent(value, maxTool)} showInfo={false} strokeColor="#722ed1" />
          </Tooltip>
        );
      },
    },
    {
      title: L("generated.deepTestToolAvgMs"),
      dataIndex: "avg_duration_ms",
      width: 110,
      render: (value: number) => Math.round(value),
    },
    {
      title: L("generated.deepTestToolSuccessRate"),
      dataIndex: "success_rate",
      width: 110,
      render: (value: number) => `${Math.round(value * 100)}%`,
    },
  ];

  const periodColumns: ColumnsType<PeriodRow> = [
    { title: L("generated.deepTestPeriod"), dataIndex: "period", width: 170 },
    { title: L("generated.deepTestCalls"), dataIndex: "model_call_count", width: 90 },
    {
      title: L("generated.deepTestMetricTokens"),
      dataIndex: "total_tokens",
      render: (value: number, row) => (
        <Tooltip title={`${value.toLocaleString()} tokens`}>
          <Progress percent={barPercent(value, row.period.includes(":") ? maxHour : maxDay)} showInfo={false} strokeColor="#13c2c2" />
        </Tooltip>
      ),
    },
    {
      title: L("generated.deepTestCacheHitRate"),
      width: 110,
      render: (_value, row) => `${Math.round(hitRate(row) * 100)}%`,
    },
    {
      title: L("generated.deepTestMetricCost"),
      width: 110,
      render: (_value, row) => `$${Number(row.estimated_cost_usd || 0).toFixed(4)}`,
    },
  ];

  const kindColumns: ColumnsType<WorkerRow> = [
    { title: L("generated.deepTestWorkerKind"), dataIndex: "worker_kind", width: 200 },
    { title: L("generated.deepTestCalls"), dataIndex: "model_call_count", width: 90 },
    {
      title: L("generated.deepTestMetricTokens"),
      dataIndex: "total_tokens",
      render: (value: number) => (
        <Progress percent={barPercent(value, Math.max(1, ...workerKinds.map((row) => row.total_tokens)))} showInfo={false} strokeColor="#fa8c16" />
      ),
    },
  ];

  const cached = Number(llm?.cached_prompt_tokens || 0);
  const uncached = Number(llm?.uncached_prompt_tokens || 0);
  const cacheRate = cached + uncached > 0 ? cached / (cached + uncached) : 0;
  const toolCallsTotal = (toolCosts || []).reduce((sum, row) => sum + row.call_count, 0);

  return (
    <Space direction="vertical" style={{ width: "100%" }} size="middle">
      <Row gutter={[12, 12]}>
        <Col span={4}><Card size="small"><Statistic title={L("generated.deepTestModelCalls")} value={llm?.model_call_count || 0} /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title={L("generated.deepTestTotalTokens")} value={llm?.total_tokens || 0} /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title={L("generated.deepTestMetricCost")} value={Number(llm?.estimated_cost_usd || 0).toFixed(4)} prefix="$" /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title={L("generated.deepTestToolCallsTotal")} value={toolCallsTotal} /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title={L("generated.deepTestCacheHitRate")} value={Math.round(cacheRate * 100)} suffix="%" /></Card></Col>
        <Col span={4}><Card size="small"><Statistic title={L("generated.deepTestFailedCalls")} value={llm?.failed_calls || 0} valueStyle={{ color: (llm?.failed_calls || 0) ? "#cf1322" : undefined }} /></Card></Col>
      </Row>

      <Space wrap>
        <Select
          value={modelFilter}
          onChange={setModelFilter}
          options={[
            { value: "all", label: L("generated.deepTestAllModels") },
            ...models.map((row) => ({ value: row.model, label: modelLabel(row.model) })),
          ]}
          style={{ width: 220 }}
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
        <Segmented
          value={toolMetric}
          onChange={(value) => setToolMetric(value as ToolMetric)}
          options={[
            { value: "calls", label: L("generated.deepTestMetricCalls") },
            { value: "avg_ms", label: L("generated.deepTestToolAvgMs") },
            { value: "success", label: L("generated.deepTestToolSuccessRate") },
          ]}
        />
      </Space>

      <Tabs
        items={[
          {
            key: "models",
            label: L("generated.deepTestModelUsageChart"),
            children: <Table<ModelRow> rowKey="model" size="small" pagination={false} columns={modelColumns} dataSource={filteredModels} />,
          },
          {
            key: "tools",
            label: L("generated.deepTestToolUsageChart"),
            children: <Table<ToolCostRow> rowKey="tool_id" size="small" pagination={false} columns={toolColumns} dataSource={(toolCosts || []).slice(0, 12)} />,
          },
          {
            key: "period",
            label: L("generated.deepTestPeriodChart"),
            children: (
              <Space direction="vertical" style={{ width: "100%" }}>
                <h4>{L("generated.deepTestByDay")}</h4>
                <Table<PeriodRow> rowKey="period" size="small" pagination={false} columns={periodColumns} dataSource={days.slice(-14)} />
                <h4>{L("generated.deepTestByHour")}</h4>
                <Table<PeriodRow> rowKey="period" size="small" pagination={false} columns={periodColumns} dataSource={hours.slice(-24)} />
              </Space>
            ),
          },
          {
            key: "kinds",
            label: L("generated.deepTestWorkerKindChart"),
            children: <Table<WorkerRow> rowKey="worker_kind" size="small" pagination={false} columns={kindColumns} dataSource={workerKinds} />,
          },
        ]}
      />
    </Space>
  );
}

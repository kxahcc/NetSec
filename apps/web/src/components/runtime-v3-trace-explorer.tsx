import { DownloadOutlined, ReloadOutlined } from "@ant-design/icons";
import {
  Alert,
  Button,
  Descriptions,
  Drawer,
  Empty,
  InputNumber,
  Select,
  Skeleton,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

import { api } from "../api";
import { useI18n } from "../i18n";
import { userFacingErrorMessage } from "../product/error-message";
import { formatCount } from "../product/number-format";
import { formatTimestamp } from "../product/time-format";
import type {
  RuntimeV3ModelExchangeTrace,
  RuntimeV3TraceExchangeListResponse,
  RuntimeV3TraceExchangeResponse,
  RuntimeV3TraceFacetsResponse,
  RuntimeV3TraceFacetValue,
  RuntimeV3TraceRequestResponse,
  RuntimeV3TraceResponseResponse,
  RuntimeV3TraceQuery,
} from "../types";
import { formatRuntimeV3Cost } from "./runtime-v3-format";
import { RuntimeV3RuntimeLogExplorer } from "./runtime-v3-runtime-log-explorer";
import { RuntimeV3ToolTraceExplorer } from "./runtime-v3-tool-trace-explorer";

const { Text } = Typography;

type TraceFilterState = {
  agent_instance_id: string;
  role: string;
  provider_identity: string;
  model_identity: string;
  status: "" | "pending" | "completed" | "failed";
  error_code: string;
  step: number | null;
};

const EMPTY_FILTERS: TraceFilterState = {
  agent_instance_id: "",
  role: "",
  provider_identity: "",
  model_identity: "",
  status: "",
  error_code: "",
  step: null,
};

function statusColor(status: RuntimeV3ModelExchangeTrace["status"]): string {
  if (status === "completed") return "green";
  if (status === "failed") return "red";
  return "gold";
}

function captureColor(
  status: RuntimeV3ModelExchangeTrace["capture_status"],
): string {
  if (status === "complete") return "green";
  if (status === "incomplete") return "orange";
  return "default";
}

function facetOptions(items: RuntimeV3TraceFacetValue[] | undefined) {
  return (items || []).map((item) => ({
    value: String(item.value),
    label: `${String(item.value)} (${formatCount(item.count)})`,
  }));
}

function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function RuntimeV3TraceExplorer({
  runId,
  autoRefresh = false,
}: {
  runId: string;
  autoRefresh?: boolean;
}) {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const [filters, setFilters] = useState<TraceFilterState>(EMPTY_FILTERS);
  const [cursorStack, setCursorStack] = useState<string[]>([""]);
  const [selectedExchangeId, setSelectedExchangeId] = useState("");
  const [downloadErrorKind, setDownloadErrorKind] = useState("");
  const [activeTab, setActiveTab] = useState("exchanges");
  const cursor = cursorStack[cursorStack.length - 1] || "";

  useEffect(() => {
    setFilters(EMPTY_FILTERS);
    setCursorStack([""]);
    setSelectedExchangeId("");
    setActiveTab("exchanges");
  }, [runId]);

  const query = useMemo<RuntimeV3TraceQuery>(() => {
    const value: RuntimeV3TraceQuery = { limit: 10 };
    if (filters.agent_instance_id) value.agent_instance_id = filters.agent_instance_id;
    if (filters.role) value.role = filters.role;
    if (filters.provider_identity) value.provider_identity = filters.provider_identity;
    if (filters.model_identity) value.model_identity = filters.model_identity;
    if (filters.status) value.status = filters.status;
    if (filters.error_code) value.error_code = filters.error_code;
    if (filters.step !== null) value.step = filters.step;
    if (cursor) value.cursor = cursor;
    return value;
  }, [cursor, filters]);

  const listQuery = useQuery({
    queryKey: ["runtime-v3-trace-exchanges", runId, query],
    queryFn: () => api.runtimeV3TraceExchanges(
      runId,
      query as Record<string, string | number | undefined>,
    ) as Promise<RuntimeV3TraceExchangeListResponse>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: autoRefresh ? 4000 : false,
    refetchIntervalInBackground: true,
  });
  const facetsQuery = useQuery({
    queryKey: ["runtime-v3-trace-facets", runId],
    queryFn: () => api.runtimeV3TraceFacets(
      runId,
    ) as Promise<RuntimeV3TraceFacetsResponse>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: autoRefresh ? 8000 : false,
  });
  const detailQuery = useQuery({
    queryKey: ["runtime-v3-trace-exchange", runId, selectedExchangeId],
    queryFn: () => api.runtimeV3TraceExchange(
      runId,
      selectedExchangeId,
    ) as Promise<RuntimeV3TraceExchangeResponse>,
    enabled: Boolean(runId && selectedExchangeId),
    retry: false,
  });
  const requestQuery = useQuery({
    queryKey: ["runtime-v3-trace-request", runId, selectedExchangeId],
    queryFn: () => api.runtimeV3TraceRequest(
      runId,
      selectedExchangeId,
    ) as Promise<RuntimeV3TraceRequestResponse>,
    enabled: Boolean(runId && selectedExchangeId),
    retry: false,
  });
  const responseQuery = useQuery({
    queryKey: ["runtime-v3-trace-response", runId, selectedExchangeId],
    queryFn: () => api.runtimeV3TraceResponse(
      runId,
      selectedExchangeId,
    ) as Promise<RuntimeV3TraceResponseResponse>,
    enabled: Boolean(runId && selectedExchangeId),
    retry: false,
  });

  const rows = listQuery.data?.exchanges || [];
  const facets = facetsQuery.data || null;
  const exchange = detailQuery.data?.exchange
    || rows.find((item) => item.exchange_id === selectedExchangeId)
    || null;
  const request = requestQuery.data?.request || null;
  const response = responseQuery.data?.response || null;
  const schemaUnavailable = listQuery.data?.schema_available === false;

  const updateFilter = <K extends keyof TraceFilterState>(
    key: K,
    value: TraceFilterState[K],
  ) => {
    setFilters((current) => ({ ...current, [key]: value }));
    setCursorStack([""]);
    setSelectedExchangeId("");
  };

  const resetFilters = () => {
    setFilters(EMPTY_FILTERS);
    setCursorStack([""]);
    setSelectedExchangeId("");
  };

  const downloadExchange = (
    exchangeId: string,
    kind: "request" | "response",
  ) => {
    setDownloadErrorKind("");
    void api.downloadRuntimeV3TraceExchange(runId, exchangeId, kind)
      .catch(() => setDownloadErrorKind(kind));
  };

  const openModelExchangeStep = (step: number) => {
    setActiveTab("exchanges");
    setFilters({ ...EMPTY_FILTERS, step });
    setCursorStack([""]);
    setSelectedExchangeId("");
    setDownloadErrorKind("");
  };

  const refresh = () => {
    void queryClient.invalidateQueries({
      queryKey: ["runtime-v3-trace-exchanges", runId],
    });
    void queryClient.invalidateQueries({
      queryKey: ["runtime-v3-trace-facets", runId],
    });
    if (selectedExchangeId) {
      void detailQuery.refetch();
      void requestQuery.refetch();
      void responseQuery.refetch();
    }
  };

  const columns: ColumnsType<RuntimeV3ModelExchangeTrace> = [
    {
      title: L("runtimeTrace.column.exchange"),
      dataIndex: "exchange_id",
      width: 112,
      render: (value: string, item) => (
        <div className="runtime-v3-trace-two-line">
          <strong title={item.operation_id}>
            {item.operation_id || "agent.decide"}
          </strong>
          <code title={value}>#{value.slice(-6)}</code>
        </div>
      ),
    },
    {
      title: L("runtimeTrace.column.started"),
      dataIndex: "started_at",
      width: 150,
      render: (value: string) => formatTimestamp(value),
    },
    {
      title: L("runtimeTrace.column.status"),
      dataIndex: "status",
      width: 82,
      render: (value: RuntimeV3ModelExchangeTrace["status"]) => (
        <Tag color={statusColor(value)}>
          {L(`runtimeTrace.status.${value}`)}
        </Tag>
      ),
    },
    {
      title: L("runtimeTrace.column.agent"),
      key: "caller",
      width: 165,
      render: (_, item) => (
        <div className="runtime-v3-trace-two-line">
          <strong title={item.agent_instance_id}>
            {item.agent_instance_id || "—"}
          </strong>
          <span>{item.role || "—"}</span>
        </div>
      ),
    },
    {
      title: L("runtimeTrace.column.model"),
      key: "model",
      width: 165,
      render: (_, item) => (
        <div className="runtime-v3-trace-two-line">
          <strong title={item.provider_identity}>
            {item.provider_identity || "—"}
          </strong>
          <span title={item.model_identity}>
            {item.model_identity || "—"}
          </span>
        </div>
      ),
    },
    {
      title: L("runtimeTrace.column.step"),
      key: "step",
      width: 95,
      render: (_, item) => (
        <div className="runtime-v3-trace-two-line">
          <strong>{`${item.step} / ${item.attempt}`}</strong>
          <span>
            <Tag color={captureColor(item.capture_status)}>
              {L(`runtimeTrace.capture.${item.capture_status}`)}
            </Tag>
          </span>
        </div>
      ),
    },
    {
      title: L("runtimeTrace.column.tokens"),
      key: "tokens",
      width: 125,
      render: (_, item) => (
        <div className="runtime-v3-trace-two-line">
          <strong title="prompt / cached / completion">
            {`${formatCount(item.prompt_tokens)} / ${formatCount(item.cached_prompt_tokens)} / ${formatCount(item.completion_tokens)}`}
          </strong>
          <span>
            {item.estimated_cost_usd === null
              ? "—"
              : formatRuntimeV3Cost(Number(item.estimated_cost_usd))}
          </span>
        </div>
      ),
    },
  ];

  const detailItems: Array<{
    key: string;
    label: string;
    children: ReactNode;
  }> = exchange ? [
    {
      key: "agent",
      label: L("runtimeTrace.agent"),
      children: exchange.agent_instance_id || "—",
    },
    {
      key: "parent",
      label: L("runtimeTrace.parentAgent"),
      children: exchange.parent_agent_instance_id || "—",
    },
    {
      key: "role",
      label: L("runtimeTrace.role"),
      children: exchange.role || "—",
    },
    {
      key: "provider",
      label: L("runtimeTrace.provider"),
      children: exchange.provider_identity || "—",
    },
    {
      key: "model",
      label: L("runtimeTrace.model"),
      children: exchange.model_identity || "—",
    },
    {
      key: "step",
      label: L("runtimeTrace.step"),
      children: `${exchange.step} / ${exchange.attempt}`,
    },
    {
      key: "request",
      label: L("runtimeTrace.providerRequestId"),
      children: exchange.provider_request_id || "—",
    },
    {
      key: "started",
      label: L("runtimeTrace.started"),
      children: formatTimestamp(exchange.started_at),
    },
    {
      key: "completed",
      label: L("runtimeTrace.completed"),
      children: exchange.completed_at
        ? formatTimestamp(exchange.completed_at)
        : L("runtimeTrace.notCompleted"),
    },
    {
      key: "capture",
      label: L("runtimeTrace.capture"),
      children: (
        <Tag color={captureColor(exchange.capture_status)}>
          {L(`runtimeTrace.capture.${exchange.capture_status}`)}
        </Tag>
      ),
    },
    {
      key: "usage",
      label: L("runtimeTrace.usage"),
      children: `${formatCount(exchange.prompt_tokens)} / ${formatCount(exchange.cached_prompt_tokens)} / ${formatCount(exchange.completion_tokens)} · ${
        exchange.estimated_cost_usd === null
          ? "—"
          : formatRuntimeV3Cost(exchange.estimated_cost_usd)
      }`,
    },
    {
      key: "error",
      label: L("runtimeTrace.error"),
      children: exchange.error_summary
        ? `${exchange.error_code}: ${exchange.error_summary}`
        : "—",
    },
  ] : [];

  const detailTabs = [
    {
      key: "request",
      label: L("runtimeTrace.requestTab"),
      children: requestQuery.isLoading ? (
        <Skeleton active paragraph={{ rows: 8 }} />
      ) : requestQuery.isError || !request ? (
        <Alert type="warning" showIcon title={L("runtimeTrace.noRequest")} />
      ) : (
        <div className="runtime-v3-trace-detail-tabs">
          {!request.complete ? (
            <Alert
              type="warning"
              showIcon
              title={L("runtimeTrace.incompleteRequest")}
              description={request.missing_positions.length
                ? `Missing: ${request.missing_positions.join(", ")}`
                : undefined}
            />
          ) : null}
          {downloadErrorKind === "request" ? (
            <Alert
              type="error"
              showIcon
              title={L("runtimeTrace.downloadFailed")}
            />
          ) : null}
          <div className="runtime-v3-trace-content-head">
            <Text strong>{L("runtimeTrace.requestJson")}</Text>
            <Button
              size="small"
              icon={<DownloadOutlined />}
              onClick={() => downloadExchange(
                selectedExchangeId,
                "request",
              )}
            >
              {L("runtimeTrace.downloadRequest")}
            </Button>
          </div>
          <pre className="runtime-v3-trace-json">
            {prettyJson({
              messages: request.messages,
              ...request.request_options,
            })}
          </pre>
          <Text strong>{L("runtimeTrace.requestMessages")}</Text>
          <pre className="runtime-v3-trace-json">
            {prettyJson(request.messages)}
          </pre>
          <Text strong>{L("runtimeTrace.requestOptions")}</Text>
          <pre className="runtime-v3-trace-json">
            {prettyJson(request.request_options)}
          </pre>
        </div>
      ),
    },
    {
      key: "response",
      label: L("runtimeTrace.responseTab"),
      children: responseQuery.isLoading ? (
        <Skeleton active paragraph={{ rows: 8 }} />
      ) : responseQuery.isError || !response || response.payload === null ? (
        <Alert type="warning" showIcon title={L("runtimeTrace.noResponse")} />
      ) : (
        <div className="runtime-v3-trace-detail-tabs">
          {!response.complete ? (
            <Alert
              type="warning"
              showIcon
              title={L("runtimeTrace.incompleteResponse")}
            />
          ) : null}
          {downloadErrorKind === "response" ? (
            <Alert
              type="error"
              showIcon
              title={L("runtimeTrace.downloadFailed")}
            />
          ) : null}
          <div className="runtime-v3-trace-content-head">
            <Text strong>{L("runtimeTrace.responseJson")}</Text>
            <Button
              size="small"
              icon={<DownloadOutlined />}
              onClick={() => downloadExchange(
                selectedExchangeId,
                "response",
              )}
            >
              {L("runtimeTrace.downloadResponse")}
            </Button>
          </div>
          <pre className="runtime-v3-trace-json">
            {prettyJson(response.payload)}
          </pre>
        </div>
      ),
    },
    {
      key: "metadata",
      label: L("runtimeTrace.metadataTab"),
      children: (
        <div className="runtime-v3-trace-detail-tabs">
          <Descriptions size="small" column={1} bordered>
            {detailItems.map((item) => (
              <Descriptions.Item key={item.key} label={item.label}>
                {item.children}
              </Descriptions.Item>
            ))}
          </Descriptions>
          <pre className="runtime-v3-trace-json">
            {prettyJson({
              metadata: exchange?.metadata || {},
              request_sha256: exchange?.request_sha256 || "",
              response_sha256: exchange?.response_sha256 || "",
              segments: exchange?.segments || [],
            })}
          </pre>
        </div>
      ),
    },
  ];

  const explorerTabs = [
    {
      key: "exchanges",
      label: L("runtimeTrace.tab.exchanges"),
      children: (
        <div className="runtime-v3-trace-model-view">
          <div className="runtime-v3-trace-tab-toolbar">
            <Text type="secondary">{L("runtimeTrace.description")}</Text>
            <Space wrap>
              <Button icon={<ReloadOutlined />} onClick={refresh}>
                {L("runtimeTrace.refresh")}
              </Button>
              <Button onClick={resetFilters}>
                {L("runtimeTrace.resetFilters")}
              </Button>
            </Space>
          </div>

          <div className="runtime-v3-trace-filters">
        <Select
          allowClear
          value={filters.agent_instance_id || undefined}
          placeholder={L("runtimeTrace.filterAgent")}
          options={facetOptions(facets?.agents)}
          onChange={(value) => updateFilter("agent_instance_id", String(value || ""))}
        />
        <Select
          allowClear
          value={filters.role || undefined}
          placeholder={L("runtimeTrace.filterRole")}
          options={facetOptions(facets?.roles)}
          onChange={(value) => updateFilter("role", String(value || ""))}
        />
        <Select
          allowClear
          value={filters.provider_identity || undefined}
          placeholder={L("runtimeTrace.filterProvider")}
          options={facetOptions(facets?.providers)}
          onChange={(value) => updateFilter("provider_identity", String(value || ""))}
        />
        <Select
          allowClear
          value={filters.model_identity || undefined}
          placeholder={L("runtimeTrace.filterModel")}
          options={facetOptions(facets?.models)}
          onChange={(value) => updateFilter("model_identity", String(value || ""))}
        />
        <Select
          allowClear
          value={filters.status || undefined}
          placeholder={L("runtimeTrace.filterStatus")}
          options={[
            { value: "pending", label: L("runtimeTrace.status.pending") },
            { value: "completed", label: L("runtimeTrace.status.completed") },
            { value: "failed", label: L("runtimeTrace.status.failed") },
          ]}
          onChange={(value) => updateFilter(
            "status",
            (value || "") as TraceFilterState["status"],
          )}
        />
        <Select
          allowClear
          value={filters.error_code || undefined}
          placeholder={L("runtimeTrace.filterError")}
          options={facetOptions(facets?.error_codes)}
          onChange={(value) => updateFilter("error_code", String(value || ""))}
        />
        <InputNumber
          min={0}
          value={filters.step}
          placeholder={L("runtimeTrace.filterStep")}
          onChange={(value) => updateFilter("step", value === null ? null : Number(value))}
        />
          </div>

          {schemaUnavailable ? (
        <Alert
          type="warning"
          showIcon
          title={L("runtimeTrace.schemaUnavailable")}
        />
      ) : listQuery.isLoading ? (
        <Skeleton active paragraph={{ rows: 7 }} />
      ) : listQuery.isError ? (
        <Alert
          type="error"
          showIcon
          title={L("runtimeTrace.loadFailed")}
          description={userFacingErrorMessage(listQuery.error, L)}
          action={<Button size="small" onClick={() => void listQuery.refetch()}>{L("r3.common.retry")}</Button>}
        />
      ) : rows.length ? (
        <>
          <Table<RuntimeV3ModelExchangeTrace>
            rowKey="exchange_id"
            size="small"
            columns={columns}
            dataSource={rows}
            tableLayout="fixed"
            pagination={false}
            scroll={{ x: 900 }}
            rowClassName={(item) => item.exchange_id === selectedExchangeId
              ? "runtime-v3-trace-row selected"
              : "runtime-v3-trace-row"}
            onRow={(item) => ({
              onClick: () => {
                setDownloadErrorKind("");
                setSelectedExchangeId(item.exchange_id);
              },
            })}
          />
          <div className="runtime-v3-trace-pager">
            <Button
              disabled={cursorStack.length <= 1}
              onClick={() => setCursorStack((current) => current.slice(0, -1))}
            >
              {L("runtimeTrace.previous")}
            </Button>
            <Button
              disabled={!listQuery.data?.next_cursor}
              onClick={() => {
                const next = listQuery.data?.next_cursor;
                if (next) setCursorStack((current) => [...current, next]);
              }}
            >
              {L("runtimeTrace.next")}
            </Button>
          </div>
        </>
      ) : (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={(
            <span>
              <strong>{L("runtimeTrace.noRecords")}</strong>
              <Text type="secondary">{L("runtimeTrace.emptyHint")}</Text>
            </span>
          )}
        />
          )}
        </div>
      ),
    },
    {
      key: "tools",
      label: L("runtimeTrace.tab.tools"),
      children: (
        <RuntimeV3ToolTraceExplorer
          runId={runId}
          autoRefresh={autoRefresh}
          onOpenExchangeStep={openModelExchangeStep}
        />
      ),
    },
    {
      key: "logs",
      label: L("runtimeTrace.tab.logs"),
      children: (
        <RuntimeV3RuntimeLogExplorer
          runId={runId}
          autoRefresh={autoRefresh}
          onOpenExchangeStep={openModelExchangeStep}
        />
      ),
    },
  ];

  return (
    <section className="panel span-12 runtime-v3-trace-explorer">
      <div className="runtime-v3-section-head-row">
        <div>
          <p className="eyebrow">{L("runtimeTrace.title")}</p>
          <h2>{L("runtimeTrace.title")}</h2>
        </div>
      </div>

      <Tabs
        activeKey={activeTab}
        className="runtime-v3-trace-primary-tabs"
        items={explorerTabs}
        onChange={setActiveTab}
      />

      <Drawer
        open={Boolean(selectedExchangeId)}
        size={760}
        destroyOnHidden
        title={(
          <Space wrap>
            <span>{L("runtimeTrace.detailTitle")}</span>
            {exchange ? (
              <Tag color={statusColor(exchange.status)}>
                {L(`runtimeTrace.status.${exchange.status}`)}
              </Tag>
            ) : null}
          </Space>
        )}
        onClose={() => {
          setDownloadErrorKind("");
          setSelectedExchangeId("");
        }}
      >
        {detailQuery.isLoading && !exchange ? (
          <Skeleton active paragraph={{ rows: 10 }} />
        ) : !exchange ? (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L("runtimeTrace.detailEmpty")}
          />
        ) : (
          <div className="runtime-v3-trace-detail">
            <code>{exchange.exchange_id}</code>
            <Tabs items={detailTabs} />
          </div>
        )}
      </Drawer>
    </section>
  );
}

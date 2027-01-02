import { ArrowRightOutlined, ReloadOutlined } from "@ant-design/icons";
import {
  Alert,
  Button,
  Descriptions,
  Drawer,
  Empty,
  Input,
  Select,
  Skeleton,
  Space,
  Table,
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
import { formatTimestamp } from "../product/time-format";
import type {
  RuntimeV3RuntimeLog,
  RuntimeV3RuntimeLogListResponse,
  RuntimeV3RuntimeLogQuery,
  RuntimeV3RuntimeLogSeverity,
} from "../types";

const { Text } = Typography;

type LogFilters = {
  severity: "" | RuntimeV3RuntimeLogSeverity;
  category: string;
  agent_instance_id: string;
  error_code: string;
};

const EMPTY_FILTERS: LogFilters = {
  severity: "",
  category: "",
  agent_instance_id: "",
  error_code: "",
};

function severityColor(severity: RuntimeV3RuntimeLogSeverity): string {
  if (severity === "error" || severity === "critical") return "red";
  if (severity === "warning") return "orange";
  if (severity === "debug") return "default";
  return "blue";
}

function JsonBlock({ value }: { value: unknown }) {
  let rendered = "";
  try {
    rendered = JSON.stringify(value, null, 2);
  } catch {
    rendered = String(value);
  }
  return <pre className="runtime-v3-trace-json">{rendered}</pre>;
}

export function RuntimeV3RuntimeLogExplorer({
  runId,
  autoRefresh = false,
  onOpenExchangeStep,
}: {
  runId: string;
  autoRefresh?: boolean;
  onOpenExchangeStep?: (step: number) => void;
}) {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const [filters, setFilters] = useState<LogFilters>(EMPTY_FILTERS);
  const [cursorStack, setCursorStack] = useState<string[]>([""]);
  const [selectedItem, setSelectedItem] = useState<RuntimeV3RuntimeLog | null>(
    null,
  );
  const cursor = cursorStack[cursorStack.length - 1] || "";

  useEffect(() => {
    setFilters(EMPTY_FILTERS);
    setCursorStack([""]);
    setSelectedItem(null);
  }, [runId]);

  const query = useMemo<RuntimeV3RuntimeLogQuery>(() => {
    const value: RuntimeV3RuntimeLogQuery = { limit: 8 };
    if (filters.severity) value.severity = filters.severity;
    if (filters.category) value.category = filters.category;
    if (filters.agent_instance_id) {
      value.agent_instance_id = filters.agent_instance_id;
    }
    if (filters.error_code) value.error_code = filters.error_code;
    if (cursor) value.before_sequence = Number(cursor);
    return value;
  }, [cursor, filters]);

  const listQuery = useQuery({
    queryKey: ["runtime-v3-runtime-logs", runId, query],
    queryFn: () => api.runtimeV3TraceLogs(
      runId,
      query as Record<string, string | number | undefined>,
    ) as Promise<RuntimeV3RuntimeLogListResponse>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: autoRefresh ? 4000 : false,
    refetchIntervalInBackground: true,
  });
  const rows = listQuery.data?.logs || [];

  const updateFilter = <K extends keyof LogFilters>(
    key: K,
    value: LogFilters[K],
  ) => {
    setFilters((current) => ({ ...current, [key]: value }));
    setCursorStack([""]);
    setSelectedItem(null);
  };

  const refresh = () => {
    void queryClient.invalidateQueries({
      queryKey: ["runtime-v3-runtime-logs", runId],
    });
  };

  const reset = () => {
    setFilters(EMPTY_FILTERS);
    setCursorStack([""]);
    setSelectedItem(null);
  };

  const columns: ColumnsType<RuntimeV3RuntimeLog> = [
    {
      title: L("runtimeTrace.log.column.sequence"),
      dataIndex: "sequence",
      width: 68,
      render: (value: number) => <code>#{value}</code>,
    },
    {
      title: L("runtimeTrace.log.column.occurred"),
      dataIndex: "occurred_at",
      width: 150,
      render: (value: string) => formatTimestamp(value),
    },
    {
      title: L("runtimeTrace.log.column.severity"),
      key: "severity",
      width: 118,
      render: (_, item) => (
        <div className="runtime-v3-trace-two-line">
          <span>
            <Tag color={severityColor(item.severity)}>
              {L(`runtimeTrace.log.severity.${item.severity}`)}
            </Tag>
          </span>
          <span title={item.category}>{item.category || "—"}</span>
        </div>
      ),
    },
    {
      title: L("runtimeTrace.log.column.event"),
      dataIndex: "event_type",
      width: 175,
      render: (value: string, item) => (
        <div className="runtime-v3-trace-two-line">
          <code title={value}>{value}</code>
          <span title={item.error_code}>{item.error_code || "—"}</span>
        </div>
      ),
    },
    {
      title: L("runtimeTrace.log.column.summary"),
      dataIndex: "summary",
      width: 225,
      ellipsis: true,
      render: (value: string) => (
        <span title={value}>{value || "—"}</span>
      ),
    },
    {
      title: L("runtimeTrace.log.column.agent"),
      dataIndex: "agent_instance_id",
      width: 145,
      ellipsis: true,
    },
  ];

  const detailItems: Array<{
    key: string;
    label: string;
    children: ReactNode;
  }> = selectedItem ? [
    {
      key: "step",
      label: L("runtimeTrace.filterStep"),
      children: selectedItem.step === null ? "—" : selectedItem.step,
    },
    {
      key: "severity",
      label: L("runtimeTrace.log.filterSeverity"),
      children: (
        <Tag color={severityColor(selectedItem.severity)}>
          {L(`runtimeTrace.log.severity.${selectedItem.severity}`)}
        </Tag>
      ),
    },
    {
      key: "category",
      label: L("runtimeTrace.log.filterCategory"),
      children: selectedItem.category || "—",
    },
    {
      key: "actor",
      label: L("runtimeTrace.log.actor"),
      children: selectedItem.actor || "—",
    },
    {
      key: "event",
      label: L("runtimeTrace.log.eventType"),
      children: selectedItem.event_type || "—",
    },
    {
      key: "template",
      label: L("runtimeTrace.log.messageTemplate"),
      children: selectedItem.message_template || "—",
    },
    {
      key: "summary",
      label: L("runtimeTrace.log.summary"),
      children: selectedItem.summary || "—",
    },
    {
      key: "agent",
      label: L("runtimeTrace.log.filterAgent"),
      children: selectedItem.agent_instance_id || "—",
    },
    {
      key: "error",
      label: L("runtimeTrace.log.filterError"),
      children: selectedItem.error_code || "—",
    },
    {
      key: "trace",
      label: L("runtimeTrace.log.traceId"),
      children: selectedItem.trace_id || "—",
    },
    {
      key: "action",
      label: L("runtimeTrace.log.action"),
      children: selectedItem.action_id || "—",
    },
    {
      key: "tool",
      label: L("runtimeTrace.log.toolCall"),
      children: selectedItem.tool_call_id || "—",
    },
    {
      key: "observation",
      label: L("runtimeTrace.log.observation"),
      children: selectedItem.observation_id || "—",
    },
    {
      key: "evidence",
      label: L("runtimeTrace.log.evidence"),
      children: selectedItem.evidence_id || "—",
    },
    {
      key: "lease",
      label: L("runtimeTrace.log.lease"),
      children: selectedItem.lease_id || "—",
    },
    {
      key: "generation",
      label: L("runtimeTrace.log.generation"),
      children: selectedItem.target_generation === null
        ? "—"
        : selectedItem.target_generation,
    },
  ] : [];

  return (
    <section className="runtime-v3-runtime-log-explorer">
      <div className="runtime-v3-section-head-row">
        <div>
          <h3>{L("runtimeTrace.log.title")}</h3>
          <Text type="secondary">{L("runtimeTrace.log.description")}</Text>
        </div>
        <Space wrap>
          <Button icon={<ReloadOutlined />} onClick={refresh}>
            {L("runtimeTrace.log.refresh")}
          </Button>
          <Button onClick={reset}>{L("runtimeTrace.log.resetFilters")}</Button>
        </Space>
      </div>

      <div className="runtime-v3-trace-filters">
        <Select
          allowClear
          value={filters.severity || undefined}
          placeholder={L("runtimeTrace.log.filterSeverity")}
          options={[
            "debug",
            "info",
            "warning",
            "error",
            "critical",
          ].map((value) => ({
            value,
            label: L(`runtimeTrace.log.severity.${value}`),
          }))}
          onChange={(value) => updateFilter(
            "severity",
            (value || "") as LogFilters["severity"],
          )}
        />
        <Input
          allowClear
          value={filters.category}
          placeholder={L("runtimeTrace.log.filterCategory")}
          onChange={(event) => updateFilter("category", event.target.value)}
        />
        <Input
          allowClear
          value={filters.agent_instance_id}
          placeholder={L("runtimeTrace.log.filterAgent")}
          onChange={(event) => updateFilter(
            "agent_instance_id",
            event.target.value,
          )}
        />
        <Input
          allowClear
          value={filters.error_code}
          placeholder={L("runtimeTrace.log.filterError")}
          onChange={(event) => updateFilter("error_code", event.target.value)}
        />
      </div>

      {listQuery.isLoading ? (
        <Skeleton active paragraph={{ rows: 6 }} />
      ) : listQuery.isError ? (
        <Alert
          type="error"
          showIcon
          title={L("runtimeTrace.log.loadFailed")}
          description={userFacingErrorMessage(listQuery.error, L)}
          action={(
            <Button size="small" onClick={() => void listQuery.refetch()}>
              {L("r3.common.retry")}
            </Button>
          )}
        />
      ) : rows.length ? (
        <>
          <Table<RuntimeV3RuntimeLog>
            rowKey="log_id"
            size="small"
            columns={columns}
            dataSource={rows}
            tableLayout="fixed"
            pagination={false}
            scroll={{ x: 900 }}
            rowClassName={(item) => (
              item.log_id === selectedItem?.log_id
                ? "runtime-v3-trace-row selected"
                : "runtime-v3-trace-row"
            )}
            onRow={(item) => ({
              onClick: () => setSelectedItem(item),
            })}
          />
          <div className="runtime-v3-trace-pager">
            <Button
              disabled={cursorStack.length <= 1}
              onClick={() => setCursorStack((current) => current.slice(0, -1))}
            >
              {L("runtimeTrace.log.previous")}
            </Button>
            <Button
              disabled={!listQuery.data?.next_cursor}
              onClick={() => {
                const next = listQuery.data?.next_cursor;
                if (next) setCursorStack((current) => [...current, next]);
              }}
            >
              {L("runtimeTrace.log.next")}
            </Button>
          </div>
        </>
      ) : (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={(
            <span>
              <strong>{L("runtimeTrace.log.noRecords")}</strong>
              <Text type="secondary">{L("runtimeTrace.log.emptyHint")}</Text>
            </span>
          )}
        />
      )}

      <Drawer
        open={Boolean(selectedItem)}
        size={760}
        destroyOnHidden
        title={L("runtimeTrace.log.detailTitle")}
        onClose={() => setSelectedItem(null)}
      >
        {!selectedItem ? (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L("runtimeTrace.log.detailEmpty")}
          />
        ) : (
          <div className="runtime-v3-trace-detail">
            {onOpenExchangeStep && selectedItem.step !== null ? (
              <Button
                type="link"
                className="runtime-v3-trace-related-action"
                icon={<ArrowRightOutlined />}
                onClick={() => {
                  if (selectedItem.step !== null) {
                    onOpenExchangeStep(selectedItem.step);
                  }
                  setSelectedItem(null);
                }}
              >
                {L("runtimeTrace.openRelatedExchange")}
              </Button>
            ) : null}
            <Descriptions size="small" column={1} bordered>
              {detailItems.map((item) => (
                <Descriptions.Item key={item.key} label={item.label}>
                  {item.children}
                </Descriptions.Item>
              ))}
            </Descriptions>
            <Text strong>{L("runtimeTrace.log.arguments")}</Text>
            <JsonBlock value={selectedItem.arguments} />
            <Text strong>{L("runtimeTrace.log.correlation")}</Text>
            <JsonBlock
              value={{
                trace_id: selectedItem.trace_id,
                run_id: selectedItem.run_id,
                project_id: selectedItem.project_id,
                work_session_id: selectedItem.work_session_id,
                sequence: selectedItem.sequence,
              }}
            />
          </div>
        )}
      </Drawer>
    </section>
  );
}

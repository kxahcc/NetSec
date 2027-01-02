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
  RuntimeV3ToolTraceItem,
  RuntimeV3ToolTraceListResponse,
  RuntimeV3ToolTraceOutcome,
  RuntimeV3ToolTraceQuery,
} from "../types";

const { Text } = Typography;

type ToolTraceFilters = {
  capability_id: string;
  outcome: "" | RuntimeV3ToolTraceOutcome;
  agent_instance_id: string;
  error_code: string;
};

const EMPTY_FILTERS: ToolTraceFilters = {
  capability_id: "",
  outcome: "",
  agent_instance_id: "",
  error_code: "",
};

function outcomeColor(outcome: RuntimeV3ToolTraceOutcome): string {
  if (outcome === "ok") return "green";
  if (outcome === "blocked") return "orange";
  if (outcome === "error" || outcome === "crashed") return "red";
  if (outcome === "running") return "blue";
  return "default";
}

function durationLabel(milliseconds: number): string {
  if (milliseconds <= 0) return "0 ms";
  if (milliseconds >= 1000) {
    return `${Math.round(milliseconds / 10) / 100} s`;
  }
  return `${milliseconds} ms`;
}

function maybeTimestamp(
  value: string | null,
  fallback: string,
): string {
  return value ? formatTimestamp(value) : fallback;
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

export function RuntimeV3ToolTraceExplorer({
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
  const [filters, setFilters] = useState<ToolTraceFilters>(EMPTY_FILTERS);
  const [cursorStack, setCursorStack] = useState<string[]>([""]);
  const [selectedItem, setSelectedItem] = useState<RuntimeV3ToolTraceItem | null>(
    null,
  );
  const cursor = cursorStack[cursorStack.length - 1] || "";

  useEffect(() => {
    setFilters(EMPTY_FILTERS);
    setCursorStack([""]);
    setSelectedItem(null);
  }, [runId]);

  const query = useMemo<RuntimeV3ToolTraceQuery>(() => {
    const value: RuntimeV3ToolTraceQuery = { limit: 10 };
    if (filters.capability_id) value.capability_id = filters.capability_id;
    if (filters.outcome) value.outcome = filters.outcome;
    if (filters.agent_instance_id) {
      value.agent_instance_id = filters.agent_instance_id;
    }
    if (filters.error_code) value.error_code = filters.error_code;
    if (cursor) value.before_sequence = Number(cursor);
    return value;
  }, [cursor, filters]);

  const listQuery = useQuery({
    queryKey: ["runtime-v3-tool-traces", runId, query],
    queryFn: () => api.runtimeV3TraceTools(
      runId,
      query as Record<string, string | number | undefined>,
    ) as Promise<RuntimeV3ToolTraceListResponse>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: autoRefresh ? 4000 : false,
    refetchIntervalInBackground: true,
  });

  const items = listQuery.data?.items || [];
  const schemaUnavailable = listQuery.data?.schema_available === false;

  const updateFilter = <K extends keyof ToolTraceFilters>(
    key: K,
    value: ToolTraceFilters[K],
  ) => {
    setFilters((current) => ({ ...current, [key]: value }));
    setCursorStack([""]);
    setSelectedItem(null);
  };

  const refresh = () => {
    void queryClient.invalidateQueries({
      queryKey: ["runtime-v3-tool-traces", runId],
    });
  };

  const reset = () => {
    setFilters(EMPTY_FILTERS);
    setCursorStack([""]);
    setSelectedItem(null);
  };

  const columns: ColumnsType<RuntimeV3ToolTraceItem> = [
    {
      title: L("runtimeTrace.tool.column.sequence"),
      dataIndex: "sequence",
      width: 68,
      render: (value: number) => <code>#{value}</code>,
    },
    {
      title: L("runtimeTrace.tool.column.started"),
      key: "started",
      width: 145,
      render: (_, item) => maybeTimestamp(
        item.trace.started_at,
        L("runtimeTrace.tool.notAvailable"),
      ),
    },
    {
      title: L("runtimeTrace.tool.column.capability"),
      key: "capability",
      width: 155,
      render: (_, item) => (
        <div className="runtime-v3-trace-two-line">
          <code title={item.trace.capability_id}>
            {item.trace.capability_id}
          </code>
          <span title={item.trace.effect_class}>
            {item.trace.effect_class || "—"}
          </span>
        </div>
      ),
    },
    {
      title: L("runtimeTrace.tool.column.outcome"),
      key: "outcome",
      width: 92,
      render: (_, item) => (
        <Tag color={outcomeColor(item.trace.outcome)}>
          {L(`runtimeTrace.tool.outcome.${item.trace.outcome}`)}
        </Tag>
      ),
    },
    {
      title: L("runtimeTrace.tool.column.provider"),
      key: "provider",
      width: 145,
      render: (_, item) => (
        <div className="runtime-v3-trace-two-line">
          <strong title={item.trace.provider}>
            {item.trace.provider || "—"}
          </strong>
          <span>{item.trace.provider_version || "—"}</span>
        </div>
      ),
    },
    {
      title: L("runtimeTrace.tool.column.duration"),
      key: "duration",
      width: 84,
      align: "right",
      render: (_, item) => durationLabel(item.trace.duration_ms),
    },
    {
      title: L("runtimeTrace.tool.column.retries"),
      key: "retries",
      width: 64,
      align: "right",
      render: (_, item) => (
        item.trace.retry_count === null ? "—" : item.trace.retry_count
      ),
    },
    {
      title: L("runtimeTrace.tool.column.observation"),
      key: "observation",
      width: 145,
      ellipsis: true,
      render: (_, item) => item.trace.observation_id || "—",
    },
  ];

  const detailItems: Array<{
    key: string;
    label: string;
    children: ReactNode;
  }> = selectedItem ? [
    {
      key: "action",
      label: L("runtimeTrace.tool.action"),
      children: selectedItem.trace.action_id || "—",
    },
    {
      key: "call",
      label: L("runtimeTrace.tool.call"),
      children: selectedItem.trace.tool_call_id || "—",
    },
    {
      key: "capability",
      label: L("runtimeTrace.tool.capability"),
      children: selectedItem.trace.capability_id || "—",
    },
    {
      key: "agent",
      label: L("runtimeTrace.tool.agent"),
      children: selectedItem.trace.agent_instance_id || "—",
    },
    {
      key: "provider",
      label: L("runtimeTrace.tool.provider"),
      children: selectedItem.trace.provider || "—",
    },
    {
      key: "version",
      label: L("runtimeTrace.tool.providerVersion"),
      children: selectedItem.trace.provider_version || "—",
    },
    {
      key: "effect",
      label: L("runtimeTrace.tool.effect"),
      children: selectedItem.trace.effect_class || "—",
    },
    {
      key: "target",
      label: L("runtimeTrace.tool.target"),
      children: selectedItem.trace.target || "—",
    },
    {
      key: "digest",
      label: L("runtimeTrace.tool.argumentsDigest"),
      children: selectedItem.trace.arguments_sha256 || "—",
    },
    {
      key: "started",
      label: L("runtimeTrace.tool.started"),
      children: maybeTimestamp(
        selectedItem.trace.started_at,
        L("runtimeTrace.tool.notAvailable"),
      ),
    },
    {
      key: "completed",
      label: L("runtimeTrace.tool.completed"),
      children: maybeTimestamp(
        selectedItem.trace.completed_at,
        L("runtimeTrace.tool.notAvailable"),
      ),
    },
    {
      key: "duration",
      label: L("runtimeTrace.tool.duration"),
      children: durationLabel(selectedItem.trace.duration_ms),
    },
    {
      key: "timeout",
      label: L("runtimeTrace.tool.timeout"),
      children: selectedItem.trace.timeout
        ? L("runtimeTrace.tool.yes")
        : L("runtimeTrace.tool.no"),
    },
    {
      key: "retries",
      label: L("runtimeTrace.tool.retries"),
      children: selectedItem.trace.retry_count === null
        ? L("runtimeTrace.tool.notAvailable")
        : selectedItem.trace.retry_count,
    },
    {
      key: "cache",
      label: L("runtimeTrace.tool.cache"),
      children: selectedItem.trace.reused_cache
        ? L("runtimeTrace.tool.yes")
        : L("runtimeTrace.tool.no"),
    },
    {
      key: "budget",
      label: L("runtimeTrace.tool.budget"),
      children: selectedItem.trace.budget_decision
        || L("runtimeTrace.tool.notAvailable"),
    },
    {
      key: "policy",
      label: L("runtimeTrace.tool.policy"),
      children: selectedItem.trace.policy_decision
        || L("runtimeTrace.tool.notAvailable"),
    },
    {
      key: "side-effect",
      label: L("runtimeTrace.tool.sideEffect"),
      children: selectedItem.trace.side_effect_possible
        ? L("runtimeTrace.tool.yes")
        : L("runtimeTrace.tool.no"),
    },
    {
      key: "cleanup",
      label: L("runtimeTrace.tool.cleanupRequired"),
      children: selectedItem.trace.cleanup_required
        ? L("runtimeTrace.tool.yes")
        : L("runtimeTrace.tool.no"),
    },
    {
      key: "cleanup-verified",
      label: L("runtimeTrace.tool.cleanupVerified"),
      children: selectedItem.trace.cleanup_verified === null
        ? L("runtimeTrace.tool.notAvailable")
        : selectedItem.trace.cleanup_verified
          ? L("runtimeTrace.tool.yes")
          : L("runtimeTrace.tool.no"),
    },
    {
      key: "observation",
      label: L("runtimeTrace.tool.observation"),
      children: selectedItem.trace.observation_id || "—",
    },
    {
      key: "evidence",
      label: L("runtimeTrace.tool.evidence"),
      children: selectedItem.trace.evidence_ids.length
        ? selectedItem.trace.evidence_ids.join(", ")
        : "—",
    },
    {
      key: "artifacts",
      label: L("runtimeTrace.tool.artifacts"),
      children: selectedItem.trace.artifact_ids.length
        ? selectedItem.trace.artifact_ids.join(", ")
        : "—",
    },
    {
      key: "error",
      label: L("runtimeTrace.tool.error"),
      children: selectedItem.trace.error_code
        ? `${selectedItem.trace.error_code}: ${selectedItem.trace.error_summary}`
        : "—",
    },
  ] : [];

  return (
    <section className="runtime-v3-tool-trace-explorer">
      <div className="runtime-v3-section-head-row">
        <div>
          <h3>{L("runtimeTrace.tool.title")}</h3>
          <Text type="secondary">{L("runtimeTrace.tool.description")}</Text>
        </div>
        <Space wrap>
          <Button icon={<ReloadOutlined />} onClick={refresh}>
            {L("runtimeTrace.tool.refresh")}
          </Button>
          <Button onClick={reset}>{L("runtimeTrace.tool.resetFilters")}</Button>
        </Space>
      </div>

      <div className="runtime-v3-trace-filters">
        <Input
          allowClear
          value={filters.capability_id}
          placeholder={L("runtimeTrace.tool.filterCapability")}
          onChange={(event) => updateFilter("capability_id", event.target.value)}
        />
        <Select
          allowClear
          value={filters.outcome || undefined}
          placeholder={L("runtimeTrace.tool.filterOutcome")}
          options={[
            "ok",
            "blocked",
            "error",
            "pending",
            "unknown",
            "crashed",
          ].map((value) => ({
            value,
            label: L(`runtimeTrace.tool.outcome.${value}`),
          }))}
          onChange={(value) => updateFilter(
            "outcome",
            (value || "") as ToolTraceFilters["outcome"],
          )}
        />
        <Input
          allowClear
          value={filters.agent_instance_id}
          placeholder={L("runtimeTrace.tool.filterAgent")}
          onChange={(event) => updateFilter(
            "agent_instance_id",
            event.target.value,
          )}
        />
        <Input
          allowClear
          value={filters.error_code}
          placeholder={L("runtimeTrace.tool.filterError")}
          onChange={(event) => updateFilter("error_code", event.target.value)}
        />
      </div>

      {schemaUnavailable ? (
        <Alert
          type="warning"
          showIcon
          title={L("runtimeTrace.tool.schemaUnavailable")}
        />
      ) : listQuery.isLoading ? (
        <Skeleton active paragraph={{ rows: 6 }} />
      ) : listQuery.isError ? (
        <Alert
          type="error"
          showIcon
          title={L("runtimeTrace.tool.loadFailed")}
          description={userFacingErrorMessage(listQuery.error, L)}
          action={(
            <Button size="small" onClick={() => void listQuery.refetch()}>
              {L("r3.common.retry")}
            </Button>
          )}
        />
      ) : items.length ? (
        <>
          <Table<RuntimeV3ToolTraceItem>
            rowKey="sequence"
            size="small"
            columns={columns}
            dataSource={items}
            tableLayout="fixed"
            pagination={false}
            scroll={{ x: 900 }}
            rowClassName={(item) => (
              item.sequence === selectedItem?.sequence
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
              {L("runtimeTrace.tool.previous")}
            </Button>
            <Button
              disabled={!listQuery.data?.next_cursor}
              onClick={() => {
                const next = listQuery.data?.next_cursor;
                if (next) setCursorStack((current) => [...current, next]);
              }}
            >
              {L("runtimeTrace.tool.next")}
            </Button>
          </div>
        </>
      ) : (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={(
            <span>
              <strong>{L("runtimeTrace.tool.noRecords")}</strong>
              <Text type="secondary">
                {L("runtimeTrace.tool.emptyHint")}
              </Text>
            </span>
          )}
        />
      )}

      <Drawer
        open={Boolean(selectedItem)}
        size={760}
        destroyOnHidden
        title={L("runtimeTrace.tool.detailTitle")}
        onClose={() => setSelectedItem(null)}
      >
        {!selectedItem ? (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={L("runtimeTrace.tool.detailEmpty")}
          />
        ) : (
          <div className="runtime-v3-trace-detail">
            {onOpenExchangeStep ? (
              <Button
                type="link"
                className="runtime-v3-trace-related-action"
                icon={<ArrowRightOutlined />}
                onClick={() => {
                  onOpenExchangeStep(selectedItem.trace.step);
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
            <Text strong>{L("runtimeTrace.tool.arguments")}</Text>
            <JsonBlock value={selectedItem.trace.arguments} />
            <Text strong>{L("runtimeTrace.tool.correlation")}</Text>
            <JsonBlock
              value={{
                trace_id: selectedItem.trace.trace_id,
                intent_id: selectedItem.trace.intent_id,
                lease_id: selectedItem.trace.lease_id,
                fencing_token: selectedItem.trace.fencing_token,
                target_generation: selectedItem.trace.target_generation,
              }}
            />
          </div>
        )}
      </Drawer>
    </section>
  );
}

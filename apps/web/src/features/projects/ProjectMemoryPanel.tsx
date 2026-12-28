import { DeleteOutlined, EyeOutlined, ReloadOutlined } from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Descriptions,
  Drawer,
  Empty,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { PagedItems } from "../../components/paged-items";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { formatCount } from "../../product/number-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { formatTimestamp } from "../../product/time-format";
import type {
  ProjectMemoryRecord,
  ProjectMemoryView,
} from "../../types/product-v3";

const { Text } = Typography;

function keyedLabel(
  L: (key: string) => string,
  prefix: string,
  value: string,
): string {
  const key = `${prefix}.${value}`;
  const label = L(key);
  return label === key ? value : label;
}

export function ProjectMemoryPanel({ projectId }: { projectId: string }) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [layer, setLayer] = useState("");
  const [includeDeleted, setIncludeDeleted] = useState(false);
  const [selected, setSelected] = useState<ProjectMemoryRecord | null>(null);
  const queryKey = productQueryKeys.projectMemory(
    projectId,
    layer,
    includeDeleted,
  );
  const memoryQuery = useQuery({
    queryKey,
    queryFn: () => productApi.getProjectMemory(projectId, {
      layer,
      includeDeleted,
      limit: 200,
    }),
    enabled: Boolean(projectId),
    refetchInterval: 10_000,
  });
  const deleteMutation = useMutation({
    mutationFn: (memoryId: string) => (
      productApi.deleteProjectMemory(projectId, memoryId)
    ),
    onSuccess: async (result) => {
      await queryClient.invalidateQueries({ queryKey });
      message.success(
        result.deleted
          ? L("r3.projects.memory.deleteSuccess")
          : L("r3.projects.memory.alreadyDeleted"),
      );
    },
    onError: (error) => {
      message.error(userFacingErrorMessage(error, L));
    },
  });
  const data = memoryQuery.data;
  const columns: ColumnsType<ProjectMemoryRecord> = [
    {
      title: L("r3.projects.memory.columnLayer"),
      dataIndex: "layer",
      width: 150,
      render: (value: string, record) => (
        <Space size={4} wrap>
          <Tag color={record.active ? "blue" : "default"}>
            {keyedLabel(L, "r3.projects.memory.layer", value)}
          </Tag>
          {!record.active ? <Tag>{L("r3.projects.memory.tombstone")}</Tag> : null}
        </Space>
      ),
    },
    {
      title: L("r3.projects.memory.columnSummary"),
      dataIndex: "summary",
      render: (value: string, record) => (
        <div className="r3-project-memory-summary">
          <Text strong>{record.kind || L("r3.projects.memory.kindUnknown")}</Text>
          <Text>{value || L("r3.projects.memory.redacted")}</Text>
          {record.target ? <Text code>{record.target}</Text> : null}
        </div>
      ),
    },
    {
      title: L("r3.projects.memory.columnTrust"),
      dataIndex: "trust_status",
      width: 130,
      render: (value: string, record) => (
        <Space direction="vertical" size={0}>
          <Tag color={value === "confirmed" ? "success" : "warning"}>
            {keyedLabel(L, "r3.projects.memory.trust", value)}
          </Tag>
          <Text type="secondary">{Math.round(Number(record.confidence || 0) * 100)}%</Text>
        </Space>
      ),
    },
    {
      title: L("r3.projects.memory.columnExpires"),
      dataIndex: "expires_at",
      width: 170,
      render: (value: string | null) => (
        value ? formatTimestamp(value) : L("r3.projects.memory.noExpiry")
      ),
    },
    {
      title: L("r3.projects.memory.columnActions"),
      key: "actions",
      width: 170,
      render: (_: unknown, record) => (
        <Space size={4}>
          <Button
            type="text"
            icon={<EyeOutlined />}
            onClick={() => setSelected(record)}
          >
            {L("r3.projects.memory.inspect")}
          </Button>
          {record.active ? (
            <Popconfirm
              title={L("r3.projects.memory.deleteConfirm")}
              description={L("r3.projects.memory.deleteHint")}
              onConfirm={() => deleteMutation.mutate(record.memory_id)}
            >
              <Button
                type="text"
                danger
                icon={<DeleteOutlined />}
                loading={deleteMutation.isPending
                  && deleteMutation.variables === record.memory_id}
              >
                {L("r3.common.delete")}
              </Button>
            </Popconfirm>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <section className="panel r3-project-memory-panel">
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.projects.memory.eyebrow")}</p>
          <h2>{L("r3.projects.memory.title")}</h2>
          <Text type="secondary">{L("r3.projects.memory.description")}</Text>
        </div>
        <Button
          icon={<ReloadOutlined />}
          loading={memoryQuery.isFetching}
          onClick={() => void memoryQuery.refetch()}
        >
          {L("r3.common.refresh")}
        </Button>
      </div>
      {data ? <ProjectMemoryOverview view={data} /> : null}
      <div className="r3-project-memory-controls">
        <Select
          style={{ minWidth: 210 }}
          value={layer}
          onChange={setLayer}
          options={[
            { value: "", label: L("r3.projects.memory.allLayers") },
            ...["agent_instance", "work_session", "project"].map((value) => ({
              value,
              label: keyedLabel(L, "r3.projects.memory.layer", value),
            })),
          ]}
        />
        <Space>
          <Switch
            checked={includeDeleted}
            onChange={setIncludeDeleted}
          />
          <Text>{L("r3.projects.memory.includeDeleted")}</Text>
        </Space>
      </div>
      {memoryQuery.isError ? (
        <Alert
          type="warning"
          showIcon
          title={L("r3.projects.memory.loadFailed")}
          description={userFacingErrorMessage(memoryQuery.error, L)}
        />
      ) : null}
      {data && !data.backend_enabled ? (
        <Alert
          type="warning"
          showIcon
          title={L("r3.projects.memory.backendDisabled")}
          description={L("r3.projects.memory.backendDisabledHint")}
        />
      ) : null}
      <Table<ProjectMemoryRecord>
        rowKey="memory_id"
        columns={columns}
        dataSource={data?.records || []}
        loading={memoryQuery.isLoading}
        pagination={{ pageSize: 6, hideOnSinglePage: true }}
        scroll={{ x: 860 }}
        locale={{
          emptyText: (
            <Empty
              image={Empty.PRESENTED_IMAGE_SIMPLE}
              description={L("r3.projects.memory.empty")}
            />
          ),
        }}
      />
      <MemoryDetailDrawer
        record={selected}
        audit={data?.audit || []}
        onClose={() => setSelected(null)}
      />
    </section>
  );
}

function ProjectMemoryOverview({ view }: { view: ProjectMemoryView }) {
  const { L } = useI18n();
  const mode = keyedLabel(L, "r3.projects.memory.mode", view.policy.mode);
  return (
    <div className="r3-metric-strip r3-project-memory-metrics">
      <div><strong>{mode}</strong><span>{L("r3.projects.memory.metricMode")}</span></div>
      <div><strong>{formatCount(view.policy.max_records)}</strong><span>{L("r3.projects.memory.metricMaxRecords")}</span></div>
      <div><strong>{formatCount(view.active_count)}</strong><span>{L("r3.projects.memory.metricActive")}</span></div>
      <div><strong>{formatCount(view.tombstone_count)}</strong><span>{L("r3.projects.memory.metricTombstones")}</span></div>
    </div>
  );
}

function MemoryDetailDrawer({
  record,
  audit,
  onClose,
}: {
  record: ProjectMemoryRecord | null;
  audit: ProjectMemoryView["audit"];
  onClose: () => void;
}) {
  const { L } = useI18n();
  const rows = record
    ? audit.filter((item) => item.memory_id === record.memory_id)
    : [];
  return (
    <Drawer
      open={Boolean(record)}
      size={620}
      title={L("r3.projects.memory.detailTitle")}
      onClose={onClose}
    >
      {record ? (
        <>
          <Descriptions
            bordered
            size="small"
            column={1}
            items={[
              {
                key: "layer",
                label: L("r3.projects.memory.columnLayer"),
                children: keyedLabel(L, "r3.projects.memory.layer", record.layer),
              },
              {
                key: "summary",
                label: L("r3.projects.memory.columnSummary"),
                children: record.summary || L("r3.projects.memory.redacted"),
              },
              {
                key: "target",
                label: L("r3.projects.memory.detailTarget"),
                children: record.target || L("r3.common.notAvailable"),
              },
              {
                key: "source",
                label: L("r3.projects.memory.detailSource"),
                children: `${record.source_kind || "-"} · ${record.source_ref || "-"}`,
              },
              {
                key: "session",
                label: L("r3.projects.memory.detailSession"),
                children: record.work_session_id || L("r3.common.notAvailable"),
              },
              {
                key: "evidence",
                label: L("r3.projects.memory.detailEvidence"),
                children: record.source_evidence_ids.length
                  ? record.source_evidence_ids.join(", ")
                  : L("r3.common.notAvailable"),
              },
              {
                key: "created",
                label: L("r3.projects.memory.detailCreated"),
                children: formatTimestamp(record.created_at),
              },
              {
                key: "expires",
                label: L("r3.projects.memory.columnExpires"),
                children: record.expires_at
                  ? formatTimestamp(record.expires_at)
                  : L("r3.projects.memory.noExpiry"),
              },
            ]}
          />
          <Text strong className="r3-project-memory-audit-title">
            {L("r3.projects.memory.auditTitle")}
          </Text>
          {rows.length ? (
            <PagedItems
              items={rows}
              pageSize={5}
              className="r3-project-memory-audit-list"
              pagerClassName="product-list-pager"
              resetKey={record?.memory_id || ""}
              getKey={(item) => item.audit_id}
              renderItem={(item) => (
                <div className="r3-project-memory-audit-row">
                  <Tag>{keyedLabel(L, "r3.projects.memory.audit", item.action)}</Tag>
                  <span>{item.actor || L("r3.common.notAvailable")}</span>
                  <Text type="secondary">{formatTimestamp(item.occurred_at)}</Text>
                  <Text type="secondary">{item.reason}</Text>
                </div>
              )}
            />
          ) : (
            <Text type="secondary">{L("r3.projects.memory.auditEmpty")}</Text>
          )}
        </>
      ) : null}
    </Drawer>
  );
}

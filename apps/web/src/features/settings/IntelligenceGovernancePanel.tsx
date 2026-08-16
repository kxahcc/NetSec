import { useCallback, useMemo, useState } from "react";

import { useI18n } from "../../i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Button,
  Card,
  Empty,
  Input,
  message,
  Popconfirm,
  AutoComplete,
  Segmented,
  Space,
  Table,
  Tag,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import {
  CheckOutlined,
  CloseOutlined,
  CopyOutlined,
  ReloadOutlined,
} from "@ant-design/icons";

import { api } from "../../api";

interface LearnedCveEntry {
  entry_id: string;
  component: string;
  versions: string[];
  cves: Array<{ id: string; severity?: string; summary?: string }>;
  source?: string;
  status?: string;
  learned_at?: string;
}

interface LearnedPayloadEntry {
  entry_id: string;
  payload_class: string;
  name?: string;
  value: string;
  source?: string;
  status?: string;
  learned_at?: string;
}

const BUILTIN_PAYLOAD_CLASSES = [
  "sqli",
  "xss",
  "command_injection",
  "ssti",
  "path_traversal",
  "lfi",
  "xxe",
  "ssrf",
  "open_redirect",
  "file_upload",
  "idor",
  "jwt_none",
];

const SEVERITY_COLOR: Record<string, string> = {
  critical: "red",
  high: "orange",
  medium: "gold",
  low: "blue",
};

function severityColor(severity: string | undefined): string {
  return SEVERITY_COLOR[(severity || "").toLowerCase()] || "default";
}

function sourceMeta(source: string | undefined): { label: string; color: string } {
  const s = (source || "").toLowerCase();
  if (s === "cve_mcp") return { label: "CVE MCP", color: "blue" };
  if (s === "knowledge") return { label: "Knowledge", color: "cyan" };
  if (s === "local_curated") return { label: "Baseline", color: "default" };
  if (s === "operator") return { label: "Operator", color: "green" };
  return { label: source || "-", color: "default" };
}

function statusColor(status: string | undefined): string {
  return (status || "") === "approved" ? "green" : "gold";
}

function formatTime(value: string | undefined): string {
  return (value || "").slice(0, 19).replace("T", " ");
}

type StatusFilterValue = "all" | "candidate" | "approved";

function StatusFilter({
  value,
  onChange,
  L,
}: {
  value: StatusFilterValue;
  onChange: (next: StatusFilterValue) => void;
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
}) {
  return (
    <Segmented<StatusFilterValue>
      value={value}
      onChange={onChange}
      options={[
        { label: L("intel.filterAll"), value: "all" },
        { label: L("intel.filterCandidate"), value: "candidate" },
        { label: L("intel.filterApproved"), value: "approved" },
      ]}
    />
  );
}

function StatsBar({
  total,
  candidates,
  approved,
  L,
}: {
  total: number;
  candidates: number;
  approved: number;
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
}) {
  return (
    <Space size="middle" wrap>
      <Tag>{L("intel.totalCount", { count: total })}</Tag>
      {candidates > 0 ? (
        <Tag color="gold">{L("intel.pendingCount", { count: candidates })}</Tag>
      ) : null}
      {approved > 0 ? (
        <Tag color="green">{L("intel.approvedCount", { count: approved })}</Tag>
      ) : null}
    </Space>
  );
}

function CopyButton({ text, L }: { text: string; L: (key: string) => string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      size="small"
      type="text"
      icon={<CopyOutlined />}
      title={L("intel.copy")}
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setCopied(true);
          message.success(L("intel.copied"));
          window.setTimeout(() => setCopied(false), 1200);
        });
      }}
    >
      {copied ? L("intel.copied") : null}
    </Button>
  );
}

function actionButtons(
  entryId: string,
  status: string | undefined,
  onApprove: (id: string) => void,
  onReject: (id: string) => void,
  L: (key: string, params?: Record<string, string | number | boolean>) => string,
) {
  if (status === "approved") {
    return <Tag color="green">{L("intel.approved")}</Tag>;
  }
  return (
    <Space>
      <Popconfirm title={L("intel.approveConfirm")} onConfirm={() => onApprove(entryId)}>
        <Button size="small" type="primary" icon={<CheckOutlined />}>
          {L("intel.approve")}
        </Button>
      </Popconfirm>
      <Popconfirm title={L("intel.rejectConfirm")} onConfirm={() => onReject(entryId)}>
        <Button size="small" danger icon={<CloseOutlined />}>
          {L("intel.reject")}
        </Button>
      </Popconfirm>
    </Space>
  );
}

export function IntelligenceGovernancePanel() {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const [payloadClass, setPayloadClass] = useState("sqli");
  const [payloadValue, setPayloadValue] = useState("");
  const [cveFilter, setCveFilter] = useState<StatusFilterValue>("candidate");
  const [payloadFilter, setPayloadFilter] = useState<StatusFilterValue>("candidate");

  const cveQuery = useQuery({
    queryKey: ["intel", "learned-cves"],
    queryFn: () => api.learnedCves() as Promise<{ entries: LearnedCveEntry[] }>,
    refetchOnWindowFocus: true,
  });
  const payloadQuery = useQuery({
    queryKey: ["intel", "learned-payloads"],
    queryFn: () => api.learnedPayloads() as Promise<{ entries: LearnedPayloadEntry[] }>,
    refetchOnWindowFocus: true,
  });

  const refresh = useCallback(() => {
    void queryClient.refetchQueries({ queryKey: ["intel"] });
  }, [queryClient]);

  const approveCve = useCallback(
    async (id: string) => {
      try {
        await api.approveLearnedCve(id);
        message.success(L("intel.approvedCve"));
        refresh();
      } catch (e) {
        message.error(String(e));
      }
    },
    [refresh],
  );
  const rejectCve = useCallback(
    async (id: string) => {
      try {
        await api.rejectLearnedCve(id);
        message.success(L("intel.candidateRemoved"));
        refresh();
      } catch (e) {
        message.error(String(e));
      }
    },
    [refresh],
  );
  const approvePayload = useCallback(
    async (id: string) => {
      try {
        await api.approveLearnedPayload(id);
        message.success(L("intel.approvedPayload"));
        refresh();
      } catch (e) {
        message.error(String(e));
      }
    },
    [refresh],
  );
  const rejectPayload = useCallback(
    async (id: string) => {
      try {
        await api.rejectLearnedPayload(id);
        message.success(L("intel.candidateRemoved"));
        refresh();
      } catch (e) {
        message.error(String(e));
      }
    },
    [refresh],
  );

  const submitPayload = useCallback(async () => {
    const value = payloadValue.trim();
    if (!value) {
      message.warning(L("intel.payloadEmpty"));
      return;
    }
    try {
      await api.submitLearnedPayload({ payload_class: payloadClass, value });
      message.success(L("intel.submitted"));
      setPayloadValue("");
      refresh();
    } catch (e) {
      message.error(String(e));
    }
  }, [payloadClass, payloadValue, refresh]);

  const allCveEntries = cveQuery.data?.entries || [];
  const allPayloadEntries = payloadQuery.data?.entries || [];
  const cveCandidates = allCveEntries.filter((e) => (e.status || "candidate") !== "approved");
  const payloadCandidates = allPayloadEntries.filter((e) => (e.status || "candidate") !== "approved");
  const cveEntries =
    cveFilter === "all"
      ? allCveEntries
      : allCveEntries.filter((e) =>
          cveFilter === "approved" ? (e.status || "candidate") === "approved" : (e.status || "candidate") !== "approved",
        );
  const payloadEntries =
    payloadFilter === "all"
      ? allPayloadEntries
      : allPayloadEntries.filter((e) =>
          payloadFilter === "approved" ? (e.status || "candidate") === "approved" : (e.status || "candidate") !== "approved",
        );

  const cveColumns: ColumnsType<LearnedCveEntry> = useMemo(
    () => [
      {
        title: L("intel.col.component"),
        key: "component",
        width: 180,
        render: (_, row) => (
          <Space direction="vertical" size={2}>
            <Typography.Text strong>{row.component}</Typography.Text>
            {(row.versions || []).length > 0 ? (
              <Space size={2} wrap>
                {(row.versions || []).map((v) => (
                  <Tag key={v} color="purple">
                    {v}
                  </Tag>
                ))}
              </Space>
            ) : null}
          </Space>
        ),
      },
      {
        title: "CVE",
        key: "cves",
        render: (_, row) => (
          <Space direction="vertical" size={4} style={{ width: "100%" }}>
            {(row.cves || []).map((c) => {
              const meta = sourceMeta(row.source);
              return (
                <Space key={c.id} size={4} wrap>
                  <Tag color="red">{c.id}</Tag>
                  <Tag color={severityColor(c.severity)}>{c.severity || "-"}</Tag>
                  <Typography.Text type="secondary" ellipsis={{ tooltip: c.summary || "" }} style={{ maxWidth: 320 }}>
                    {(c.summary || "").slice(0, 90) || "-"}
                  </Typography.Text>
                  <CopyButton text={c.id} L={L} />
                  <Tag color={meta.color}>{meta.label}</Tag>
                </Space>
              );
            })}
          </Space>
        ),
      },
      {
        title: L("intel.col.status"),
        dataIndex: "status",
        width: 90,
        render: (v: string) => (
          <Tag color={statusColor(v)}>{v === "approved" ? L("intel.approved") : L("intel.candidate")}</Tag>
        ),
      },
      { title: L("intel.col.learnedAt"), dataIndex: "learned_at", width: 150, render: (v: string) => formatTime(v) },
      {
        title: L("intel.col.actions"),
        key: "actions",
        width: 140,
        render: (_, row) => actionButtons(row.entry_id, row.status, approveCve, rejectCve, L),
      },
    ],
    [approveCve, rejectCve],
  );

  const payloadColumns: ColumnsType<LearnedPayloadEntry> = useMemo(
    () => [
      { title: L("intel.col.class"), dataIndex: "payload_class", width: 140, render: (v: string) => <Tag color="blue">{v}</Tag> },
      { title: L("intel.col.name"), dataIndex: "name", width: 120, render: (v: string) => (v ? <Typography.Text>{v}</Typography.Text> : <Typography.Text type="secondary">-</Typography.Text>) },
      {
        title: L("intel.col.payload"),
        dataIndex: "value",
        render: (v: string) => (
          <Space size={4}>
            <Typography.Text code ellipsis={{ tooltip: v }} style={{ maxWidth: 420 }}>
              {v}
            </Typography.Text>
            <CopyButton text={v} L={L} />
          </Space>
        ),
      },
      {
        title: L("intel.col.source"),
        dataIndex: "source",
        width: 110,
        render: (v: string) => {
          const meta = sourceMeta(v);
          return <Tag color={meta.color}>{meta.label}</Tag>;
        },
      },
      {
        title: L("intel.col.status"),
        dataIndex: "status",
        width: 90,
        render: (v: string) => (
          <Tag color={statusColor(v)}>{v === "approved" ? L("intel.approved") : L("intel.candidate")}</Tag>
        ),
      },
      { title: L("intel.col.learnedAt"), dataIndex: "learned_at", width: 150, render: (v: string) => formatTime(v) },
      {
        title: L("intel.col.actions"),
        key: "actions",
        width: 140,
        render: (_, row) => actionButtons(row.entry_id, row.status, approvePayload, rejectPayload, L),
      },
    ],
    [approvePayload, rejectPayload],
  );

  return (
    <Space direction="vertical" style={{ width: "100%" }} size="middle">
      <Card
        title={L("intel.title.cve")}
        extra={
          <Space wrap>
            <StatusFilter value={cveFilter} onChange={setCveFilter} L={L} />
            <Button size="small" icon={<ReloadOutlined />} onClick={refresh}>
              {L("intel.refresh")}
            </Button>
          </Space>
        }
      >
        <Typography.Paragraph type="secondary">
          {L("intel.cveDesc")}
          <Typography.Text code>configs/cve-curated.json</Typography.Text>
          {L("intel.baselineCve")}
        </Typography.Paragraph>
        <div style={{ marginBottom: 12 }}>
          <StatsBar
            total={allCveEntries.length}
            candidates={cveCandidates.length}
            approved={allCveEntries.length - cveCandidates.length}
            L={L}
          />
        </div>
        {cveEntries.length ? (
          <Table
            rowKey="entry_id"
            size="small"
            columns={cveColumns}
            dataSource={cveEntries}
            pagination={{ pageSize: 8 }}
            expandable={{
              expandedRowRender: (row) => (
                <Space direction="vertical" size={4} style={{ width: "100%" }}>
                  {(row.cves || []).map((c) => (
                    <div key={c.id}>
                      <Space size={6} wrap>
                        <Tag color="red">{c.id}</Tag>
                        <Tag color={severityColor(c.severity)}>{c.severity || "-"}</Tag>
                        <CopyButton text={c.id} L={L} />
                      </Space>
                      <Typography.Paragraph type="secondary" style={{ marginBottom: 0, marginTop: 4 }}>
                        {c.summary || L("intel.noSummary")}
                      </Typography.Paragraph>
                    </div>
                  ))}
                </Space>
              ),
            }}
          />
        ) : (
          <Empty description={L("intel.emptyCve")} />
        )}
      </Card>

      <Card
        title={L("intel.title.payload")}
        extra={
          <Space wrap>
            <StatusFilter value={payloadFilter} onChange={setPayloadFilter} L={L} />
            <Button size="small" icon={<ReloadOutlined />} onClick={refresh}>
              {L("intel.refresh")}
            </Button>
          </Space>
        }
      >
        <Typography.Paragraph type="secondary">
          {L("intel.payloadDesc")}
          <Typography.Text code>configs/payload-library.json</Typography.Text>
          {L("intel.baselinePayload")}
        </Typography.Paragraph>
        <Space.Compact style={{ width: "100%", marginBottom: 4 }}>
          <AutoComplete
            value={payloadClass}
            onChange={setPayloadClass}
            style={{ width: 220 }}
            options={BUILTIN_PAYLOAD_CLASSES.map((c) => ({ value: c }))}
            placeholder={L("intel.placeholderClass")}
          />
          <Input
            placeholder={L("intel.placeholderPayload")}
            value={payloadValue}
            onChange={(e) => setPayloadValue(e.target.value)}
            onPressEnter={submitPayload}
          />
          <Button type="primary" onClick={submitPayload}>
            {L("intel.submitCandidate")}
          </Button>
        </Space.Compact>
        <Typography.Paragraph type="secondary" style={{ marginTop: 4 }}>
          {L("intel.customClassHint")}
        </Typography.Paragraph>
        <div style={{ marginBottom: 12 }}>
          <StatsBar
            total={allPayloadEntries.length}
            candidates={payloadCandidates.length}
            approved={allPayloadEntries.length - payloadCandidates.length}
            L={L}
          />
        </div>
        {payloadEntries.length ? (
          <Table
            rowKey="entry_id"
            size="small"
            columns={payloadColumns}
            dataSource={payloadEntries}
            pagination={{ pageSize: 8 }}
            expandable={{
              expandedRowRender: (row) => (
                <Space direction="vertical" size={4} style={{ width: "100%" }}>
                  <Space size={4}>
                    <Tag color="blue">{row.payload_class}</Tag>
                    <CopyButton text={row.value} L={L} />
                  </Space>
                  <Typography.Paragraph
                    style={{
                      marginBottom: 0,
                      fontFamily: "SFMono-Regular, Consolas, monospace",
                      wordBreak: "break-all",
                      whiteSpace: "pre-wrap",
                    }}
                  >
                    {row.value}
                  </Typography.Paragraph>
                </Space>
              ),
            }}
          />
        ) : (
          <Empty description={L("intel.emptyPayload")} />
        )}
      </Card>
    </Space>
  );
}

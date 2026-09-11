import { useCallback, useMemo, useState } from "react";

import { useI18n } from "../../i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Button,
  Card,
  Checkbox,
  Empty,
  Input,
  message,
  Popconfirm,
  AutoComplete,
  Segmented,
  Space,
  Table,
  Tag,
  Tooltip,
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

interface EvidenceLearningEntry {
  entry_id: string;
  component?: string;
  versions?: string[];
  category?: string;
  cwe?: string;
  title?: string;
  verification?: string;
  evidence_refs?: string[];
  source_engagement?: string;
  status?: string;
  created_at?: string;
}

interface ProbeSpecCandidate {
  candidate_id: string;
  class: string;
  probe_template?: string;
  verdict_markers?: string[];
  category?: string;
  cwe?: string;
  evidence_standard?: string;
  url_hint?: string[];
  executor?: {
    kind?: string;
    method?: string;
    response_markers?: string[];
    status_codes?: number[];
  } | null;
  execution_mode?: string;
  reason?: string;
  source_engagement?: string;
  validation_errors?: string[];
  status?: string;
  created_at?: string;
}

interface ProbeSpecCatalogEntry {
  class?: string;
  category?: string;
  cwe?: string;
  title?: string;
  probe_template?: string;
  verdict_markers?: string[];
  evidence_standard?: string;
  url_hint?: string[];
  executor?: ProbeSpecCandidate["executor"];
  execution_mode?: string;
  builtin?: boolean;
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

function sourceMeta(source: string | undefined): { label: string; color: string } | null {
  const s = (source || "").toLowerCase();
  if (s === "baseline" || s === "local_curated") return null;
  if (s === "cve_mcp") return { label: "CVE MCP", color: "blue" };
  if (s === "knowledge") return { label: "Knowledge", color: "cyan" };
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

function BatchApproveButton({
  selectedCount,
  onApprove,
  L,
}: {
  selectedCount: number;
  onApprove: () => void;
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
}) {
  return (
    <Popconfirm
      title={L("intel.batchApproveConfirm", { count: selectedCount })}
      onConfirm={onApprove}
      disabled={selectedCount === 0}
    >
      <Button size="small" type="primary" icon={<CheckOutlined />} disabled={selectedCount === 0}>
        {L("intel.batchApprove", { count: selectedCount })}
      </Button>
    </Popconfirm>
  );
}

function BatchRejectButton({
  selectedCount,
  onReject,
  L,
}: {
  selectedCount: number;
  onReject: () => void;
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
}) {
  return (
    <Popconfirm
      title={L("intel.batchRejectConfirm", { count: selectedCount })}
      onConfirm={onReject}
      disabled={selectedCount === 0}
    >
      <Button size="small" danger icon={<CloseOutlined />} disabled={selectedCount === 0}>
        {L("intel.batchReject", { count: selectedCount })}
      </Button>
    </Popconfirm>
  );
}

function SelectAllCheckbox({
  candidateCount,
  selectedKeys,
  onToggle,
  L,
}: {
  candidateCount: number;
  selectedKeys: React.Key[];
  onToggle: () => void;
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
}) {
  if (candidateCount === 0) return null;
  const checked = selectedKeys.length >= candidateCount;
  return (
    <Checkbox
      indeterminate={selectedKeys.length > 0 && !checked}
      checked={checked}
      onChange={onToggle}
    >
      {L("intel.selectAllCandidates", { count: candidateCount })}
    </Checkbox>
  );
}

export function IntelligenceGovernancePanel() {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const [payloadClass, setPayloadClass] = useState("sqli");
  const [payloadValue, setPayloadValue] = useState("");
  const [cveFilter, setCveFilter] = useState<StatusFilterValue>("all");
  const [payloadFilter, setPayloadFilter] = useState<StatusFilterValue>("all");
  const [selectedCveKeys, setSelectedCveKeys] = useState<React.Key[]>([]);
  const [selectedPayloadKeys, setSelectedPayloadKeys] = useState<React.Key[]>([]);
  const [evidenceFilter, setEvidenceFilter] = useState<StatusFilterValue>("all");
  const [probeFilter, setProbeFilter] = useState<StatusFilterValue>("all");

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
  const evidenceQuery = useQuery({
    queryKey: ["intel", "evidence-learning"],
    queryFn: () => api.evidenceLearning() as Promise<{ entries: EvidenceLearningEntry[] }>,
    refetchOnWindowFocus: true,
  });
  const probeSpecQuery = useQuery({
    queryKey: ["intel", "probe-spec-candidates"],
    queryFn: () => api.probeSpecCandidates() as Promise<{ entries: ProbeSpecCandidate[] }>,
    refetchOnWindowFocus: true,
  });
  const probeCatalogQuery = useQuery({
    queryKey: ["intel", "probe-spec-catalog"],
    queryFn: () => api.probeSpecs() as Promise<{ specs: Record<string, ProbeSpecCatalogEntry> }>,
    refetchOnWindowFocus: true,
  });

  const refresh = useCallback(() => {
    setSelectedCveKeys([]);
    setSelectedPayloadKeys([]);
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

  const batchApproveCves = useCallback(async () => {
    let ok = 0;
    let failed = 0;
    for (const id of selectedCveKeys) {
      try {
        await api.approveLearnedCve(String(id));
        ok += 1;
      } catch {
        failed += 1;
      }
    }
    message.success(L("intel.batchApproved", { ok, failed }));
    refresh();
  }, [selectedCveKeys, refresh]);

  const batchApprovePayloads = useCallback(async () => {
    let ok = 0;
    let failed = 0;
    for (const id of selectedPayloadKeys) {
      try {
        await api.approveLearnedPayload(String(id));
        ok += 1;
      } catch {
        failed += 1;
      }
    }
    message.success(L("intel.batchApproved", { ok, failed }));
    refresh();
  }, [selectedPayloadKeys, refresh]);

  const batchRejectCves = useCallback(async () => {
    let ok = 0;
    let failed = 0;
    for (const id of selectedCveKeys) {
      try {
        await api.rejectLearnedCve(String(id));
        ok += 1;
      } catch {
        failed += 1;
      }
    }
    message.success(L("intel.batchRejected", { ok, failed }));
    refresh();
  }, [selectedCveKeys, refresh]);

  const batchRejectPayloads = useCallback(async () => {
    let ok = 0;
    let failed = 0;
    for (const id of selectedPayloadKeys) {
      try {
        await api.rejectLearnedPayload(String(id));
        ok += 1;
      } catch {
        failed += 1;
      }
    }
    message.success(L("intel.batchRejected", { ok, failed }));
    refresh();
  }, [selectedPayloadKeys, refresh]);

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
  const evidenceEntries = evidenceQuery.data?.entries || [];
  const evidenceCandidates = evidenceEntries.filter((entry) => (entry.status || "candidate") !== "approved");
  const evidenceFiltered =
    evidenceFilter === "all"
      ? evidenceEntries
      : evidenceEntries.filter((entry) =>
          evidenceFilter === "approved"
            ? (entry.status || "candidate") === "approved"
            : (entry.status || "candidate") !== "approved",
        );
  const probeCandidates = probeSpecQuery.data?.entries || [];
  const probeFiltered =
    probeFilter === "all"
      ? probeCandidates
      : probeCandidates.filter((entry) =>
          probeFilter === "approved"
            ? (entry.status || "candidate") === "approved"
            : (entry.status || "candidate") !== "approved",
        );
  const probeCatalogEntries = Object.entries(probeCatalogQuery.data?.specs || {}).map(([key, value]) => ({
    key,
    ...value,
    class: value.class || key,
  }));

  const cveColumns: ColumnsType<LearnedCveEntry> = useMemo(
    () => [
      {
        title: L("intel.col.component"),
        key: "component", sorter: (a, b) => (a.component || "").localeCompare(b.component || ""),
        width: 170,
        render: (_, row) => (
          <Space orientation="vertical" size={2}>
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
          <Space orientation="vertical" size={4} style={{ width: "100%" }}>
            {(row.cves || []).map((c) => (
              <Space key={c.id} size={4} wrap>
                <Tag color="red">{c.id}</Tag>
                <Tag color={severityColor(c.severity)}>{c.severity || "-"}</Tag>
                <Typography.Text type="secondary" ellipsis={{ tooltip: c.summary || "" }} style={{ maxWidth: 320 }}>
                  {(c.summary || "").slice(0, 90) || "-"}
                </Typography.Text>
                <CopyButton text={c.id} L={L} />
              </Space>
            ))}
          </Space>
        ),
      },
      {
        title: L("intel.col.status"),
        dataIndex: "status", sorter: (a, b) => (a.status || "").localeCompare(b.status || ""),
        width: 90,
        render: (v: string) => (
          <Tag color={statusColor(v)}>{v === "approved" ? L("intel.approved") : L("intel.candidate")}</Tag>
        ),
      },
      {
        title: L("intel.col.source"),
        dataIndex: "source",
        sorter: (a, b) => (a.source || "").localeCompare(b.source || ""),
        width: 130,
        render: (v: string) =>
          v ? <Tag color="geekblue">{v}</Tag> : <Typography.Text type="secondary">-</Typography.Text>,
      },
      { title: L("intel.col.learnedAt"), dataIndex: "learned_at", sorter: (a, b) => (a.learned_at || "").localeCompare(b.learned_at || ""), width: 150, render: (v: string) => formatTime(v) },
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
      { title: L("intel.col.class"), dataIndex: "payload_class", sorter: (a, b) => (a.payload_class || "").localeCompare(b.payload_class || ""), width: 140, render: (v: string) => <Tag color="blue">{v}</Tag> },
      { title: L("intel.col.name"), dataIndex: "name", sorter: (a, b) => (a.name || "").localeCompare(b.name || ""), width: 120, render: (v: string) => (v ? <Typography.Text>{v}</Typography.Text> : <Typography.Text type="secondary">-</Typography.Text>) },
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
        title: L("intel.col.status"),
        dataIndex: "status", sorter: (a, b) => (a.status || "").localeCompare(b.status || ""),
        width: 90,
        render: (v: string) => (
          <Tag color={statusColor(v)}>{v === "approved" ? L("intel.approved") : L("intel.candidate")}</Tag>
        ),
      },
      {
        title: L("intel.col.verifiedSource"),
        dataIndex: "source",
        sorter: (a, b) => (a.source || "").localeCompare(b.source || ""),
        width: 150,
        render: (v: string) =>
          v ? <Tag color="geekblue">{v}</Tag> : <Typography.Text type="secondary">-</Typography.Text>,
      },
      { title: L("intel.col.learnedAt"), dataIndex: "learned_at", sorter: (a, b) => (a.learned_at || "").localeCompare(b.learned_at || ""), width: 150, render: (v: string) => formatTime(v) },
      {
        title: L("intel.col.actions"),
        key: "actions",
        width: 140,
        render: (_, row) => actionButtons(row.entry_id, row.status, approvePayload, rejectPayload, L),
      },
    ],
    [approvePayload, rejectPayload],
  );

  function executionModeLabel(mode: string | undefined): string {
    if (mode === "builtin_deterministic") return L("intel.executionBuiltin");
    if (mode === "bounded_http_marker") return L("intel.executionBounded");
    return L("intel.executionGuidance");
  }

  function executionModeColor(mode: string | undefined): string {
    if (mode === "builtin_deterministic") return "green";
    if (mode === "bounded_http_marker") return "blue";
    return "gold";
  }

  async function approveEvidence(id: string) {
    try {
      await api.approveEvidenceLearning(id);
      message.success(L("intel.approvedEvidence"));
      refresh();
    } catch (e) {
      message.error(String(e));
    }
  }

  async function rejectEvidence(id: string) {
    try {
      await api.rejectEvidenceLearning(id);
      message.success(L("intel.rejectedCandidate"));
      refresh();
    } catch (e) {
      message.error(String(e));
    }
  }

  async function approveProbe(id: string) {
    try {
      await api.approveProbeSpecCandidate(id);
      message.success(L("intel.approvedProbe"));
      refresh();
    } catch (e) {
      message.error(String(e));
    }
  }

  async function rejectProbe(id: string) {
    try {
      await api.rejectProbeSpecCandidate(id);
      message.success(L("intel.rejectedCandidate"));
      refresh();
    } catch (e) {
      message.error(String(e));
    }
  }

  const evidenceColumns: ColumnsType<EvidenceLearningEntry> = [
    {
      title: L("intel.col.component"),
      key: "component",
      sorter: (a, b) => (a.component || "").localeCompare(b.component || ""),
      width: 180,
      render: (_, row) => (
        <Space orientation="vertical" size={2}>
          <Typography.Text strong>{row.component || L("intel.noSummary")}</Typography.Text>
          <Space size={2} wrap>
            {(row.versions || []).map((version) => (
              <Tag key={version} color="purple">{version}</Tag>
            ))}
          </Space>
        </Space>
      ),
    },
    {
      title: L("intel.col.category"),
      dataIndex: "category",
      sorter: (a, b) => (a.category || "").localeCompare(b.category || ""),
      width: 150,
      render: (value: string) => value ? <Tag color="blue">{value}</Tag> : "-",
    },
    {
      title: L("intel.col.cwe"),
      dataIndex: "cwe",
      sorter: (a, b) => (a.cwe || "").localeCompare(b.cwe || ""),
      width: 105,
      render: (value: string) => value ? <Tag color="orange">{value}</Tag> : "-",
    },
    {
      title: L("intel.col.title"),
      dataIndex: "title",
      sorter: (a, b) => (a.title || "").localeCompare(b.title || ""),
      ellipsis: { showTitle: true },
    },
    {
      title: L("intel.col.reuseScope"),
      key: "reuseScope",
      width: 190,
      render: () => (
        <Tooltip title={L("intel.reuseScopeEvidenceHint")}>
          <Tag color="cyan">{L("intel.reuseScopeEvidence")}</Tag>
        </Tooltip>
      ),
    },
    {
      title: L("intel.col.status"),
      dataIndex: "status",
      sorter: (a, b) => (a.status || "").localeCompare(b.status || ""),
      width: 100,
      render: (value: string) => (
        <Tag color={statusColor(value)}>
          {value === "approved" ? L("intel.approved") : L("intel.candidate")}
        </Tag>
      ),
    },
    {
      title: L("intel.col.actions"),
      key: "actions",
      width: 150,
      render: (_, row) => actionButtons(row.entry_id, row.status, approveEvidence, rejectEvidence, L),
    },
  ];

  const probeColumns: ColumnsType<ProbeSpecCandidate> = [
    {
      title: L("intel.col.class"),
      dataIndex: "class",
      sorter: (a, b) => a.class.localeCompare(b.class),
      width: 190,
      render: (value: string) => <Typography.Text code>{value}</Typography.Text>,
    },
    {
      title: L("intel.col.category"),
      dataIndex: "category",
      sorter: (a, b) => (a.category || "").localeCompare(b.category || ""),
      width: 145,
      render: (value: string) => value ? <Tag color="blue">{value}</Tag> : "-",
    },
    {
      title: L("intel.executionMode"),
      dataIndex: "execution_mode",
      sorter: (a, b) => (a.execution_mode || "").localeCompare(b.execution_mode || ""),
      width: 180,
      render: (value: string) => <Tag color={executionModeColor(value)}>{executionModeLabel(value)}</Tag>,
    },
    {
      title: L("intel.col.status"),
      dataIndex: "status",
      sorter: (a, b) => (a.status || "").localeCompare(b.status || ""),
      width: 100,
      render: (value: string, row) => (
        <Tag color={row.validation_errors?.length ? "red" : statusColor(value)}>
          {row.validation_errors?.length ? L("intel.invalid") : value === "approved" ? L("intel.approved") : L("intel.candidate")}
        </Tag>
      ),
    },
    {
      title: L("intel.col.actions"),
      key: "actions",
      width: 150,
      render: (_, row) => row.status === "approved" ? (
        <Tag color="green">{L("intel.approved")}</Tag>
      ) : (
        <Space>
          <Popconfirm title={L("intel.approveConfirm")} onConfirm={() => void approveProbe(row.candidate_id)}>
            <Button size="small" type="primary" icon={<CheckOutlined />} disabled={!!row.validation_errors?.length}>
              {L("intel.approve")}
            </Button>
          </Popconfirm>
          <Popconfirm title={L("intel.rejectConfirm")} onConfirm={() => void rejectProbe(row.candidate_id)}>
            <Button size="small" danger icon={<CloseOutlined />}>
              {L("intel.reject")}
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  ];

  const probeCatalogColumns: ColumnsType<ProbeSpecCatalogEntry & { key: string }> = [
    {
      title: L("intel.col.class"),
      dataIndex: "class",
      sorter: (a, b) => (a.class || "").localeCompare(b.class || ""),
      width: 190,
      render: (value: string) => <Typography.Text code>{value}</Typography.Text>,
    },
    {
      title: L("intel.col.category"),
      dataIndex: "category",
      sorter: (a, b) => (a.category || "").localeCompare(b.category || ""),
      width: 145,
      render: (value: string) => value ? <Tag color="blue">{value}</Tag> : "-",
    },
    {
      title: L("intel.col.cwe"),
      dataIndex: "cwe",
      sorter: (a, b) => (a.cwe || "").localeCompare(b.cwe || ""),
      width: 105,
      render: (value: string) => value ? <Tag color="orange">{value}</Tag> : "-",
    },
    {
      title: L("intel.executionMode"),
      dataIndex: "execution_mode",
      sorter: (a, b) => (a.execution_mode || "").localeCompare(b.execution_mode || ""),
      width: 180,
      render: (value: string) => <Tag color={executionModeColor(value)}>{executionModeLabel(value)}</Tag>,
    },
    {
      title: L("intel.col.builtin"),
      dataIndex: "builtin",
      width: 90,
      render: (value: boolean) => <Tag color={value ? "cyan" : "green"}>{value ? L("intel.builtin") : L("intel.custom")}</Tag>,
    },
    {
      title: L("intel.col.evidenceStandard"),
      dataIndex: "evidence_standard",
      ellipsis: { showTitle: true },
      render: (value: string) => value || L("intel.noSummary"),
    },
  ];

  const cveRowSelection = {
    selectedRowKeys: selectedCveKeys,
    onChange: setSelectedCveKeys,
    preserveSelectedRowKeys: true,
    getCheckboxProps: (row: LearnedCveEntry) => ({ disabled: (row.status || "candidate") === "approved" }),
  };
  const payloadRowSelection = {
    selectedRowKeys: selectedPayloadKeys,
    onChange: setSelectedPayloadKeys,
    preserveSelectedRowKeys: true,
    getCheckboxProps: (row: LearnedPayloadEntry) => ({ disabled: (row.status || "candidate") === "approved" }),
  };
  const [cvePage, setCvePage] = useState(1);
  const [cvePageSize, setCvePageSize] = useState(8);
  const [payloadPage, setPayloadPage] = useState(1);
  const [payloadPageSize, setPayloadPageSize] = useState(8);
  const [evidencePage, setEvidencePage] = useState(1);
  const [evidencePageSize, setEvidencePageSize] = useState(8);
  const [probePage, setProbePage] = useState(1);
  const [probePageSize, setProbePageSize] = useState(8);
  const [probeCatalogPage, setProbeCatalogPage] = useState(1);
  const [probeCatalogPageSize, setProbeCatalogPageSize] = useState(8);
  const cvePagination = useMemo(
    () => ({
      current: cvePage,
      pageSize: cvePageSize,
      showSizeChanger: true,
      pageSizeOptions: [8, 20, 50, 100],
      showTotal: (total: number) => L("intel.totalCount", { count: total }),
      onChange: (page: number) => setCvePage(page),
      onShowSizeChange: (_: number, size: number) => {
        setCvePageSize(size);
        setCvePage(1);
      },
    }),
    [cvePage, cvePageSize, L],
  );
  const payloadPagination = useMemo(
    () => ({
      current: payloadPage,
      pageSize: payloadPageSize,
      showSizeChanger: true,
      pageSizeOptions: [8, 20, 50, 100],
      showTotal: (total: number) => L("intel.totalCount", { count: total }),
      onChange: (page: number) => setPayloadPage(page),
      onShowSizeChange: (_: number, size: number) => {
        setPayloadPageSize(size);
        setPayloadPage(1);
      },
    }),
    [payloadPage, payloadPageSize, L],
  );

  const evidencePagination = useMemo(
    () => ({
      current: evidencePage,
      pageSize: evidencePageSize,
      showSizeChanger: true,
      pageSizeOptions: [8, 20, 50, 100],
      showTotal: (total: number) => L("intel.totalCount", { count: total }),
      onChange: (page: number) => setEvidencePage(page),
      onShowSizeChange: (_: number, size: number) => {
        setEvidencePageSize(size);
        setEvidencePage(1);
      },
    }),
    [evidencePage, evidencePageSize, L],
  );
  const probePagination = useMemo(
    () => ({
      current: probePage,
      pageSize: probePageSize,
      showSizeChanger: true,
      pageSizeOptions: [8, 20, 50, 100],
      showTotal: (total: number) => L("intel.totalCount", { count: total }),
      onChange: (page: number) => setProbePage(page),
      onShowSizeChange: (_: number, size: number) => {
        setProbePageSize(size);
        setProbePage(1);
      },
    }),
    [probePage, probePageSize, L],
  );
  const probeCatalogPagination = useMemo(
    () => ({
      current: probeCatalogPage,
      pageSize: probeCatalogPageSize,
      showSizeChanger: true,
      pageSizeOptions: [8, 20, 50, 100],
      showTotal: (total: number) => L("intel.totalCount", { count: total }),
      onChange: (page: number) => setProbeCatalogPage(page),
      onShowSizeChange: (_: number, size: number) => {
        setProbeCatalogPageSize(size);
        setProbeCatalogPage(1);
      },
    }),
    [probeCatalogPage, probeCatalogPageSize, L],
  );

  return (
    <Space orientation="vertical" style={{ width: "100%" }} size="middle">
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
        <div style={{ marginBottom: 12, display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <StatsBar
            total={allCveEntries.length}
            candidates={cveCandidates.length}
            approved={allCveEntries.length - cveCandidates.length}
            L={L}
          />
          <SelectAllCheckbox
            candidateCount={cveCandidates.length}
            selectedKeys={selectedCveKeys}
            onToggle={() =>
              setSelectedCveKeys((current) =>
                current.length >= cveCandidates.length
                  ? []
                  : cveCandidates.map((entry) => entry.entry_id),
              )
            }
            L={L}
          />
          <BatchApproveButton
            selectedCount={selectedCveKeys.length}
            onApprove={batchApproveCves}
            L={L}
          />
          <BatchRejectButton
            selectedCount={selectedCveKeys.length}
            onReject={batchRejectCves}
            L={L}
          />
        </div>
        {cveEntries.length ? (
          <Table
            rowKey="entry_id"
            size="small"
            columns={cveColumns}
            dataSource={cveEntries}
            pagination={cvePagination}
            rowSelection={cveRowSelection}
            expandable={{
              expandedRowRender: (row) => (
                <div style={{ padding: "4px 8px" }}>
                  <Typography.Text type="secondary" style={{ display: "block", marginBottom: 8 }}>
                    {L("intel.col.component")}: <Typography.Text strong>{row.component}</Typography.Text>
                    {(row.versions || []).map((v) => (
                      <Tag key={v} color="purple" style={{ marginLeft: 8 }}>
                        {v}
                      </Tag>
                    ))}
                  </Typography.Text>
                  {(row.cves || []).map((c) => (
                    <div
                      key={c.id}
                      style={{
                        border: "1px solid #f0f0f0",
                        borderRadius: 8,
                        padding: "8px 12px",
                        marginBottom: 8,
                        background: "#fafafa",
                      }}
                    >
                      <Space size={6} wrap style={{ marginBottom: 4 }}>
                        <Typography.Text strong>{c.id}</Typography.Text>
                        <Tag color={severityColor(c.severity)}>{c.severity || "-"}</Tag>
                        <CopyButton text={c.id} L={L} />
                      </Space>
                      <Typography.Paragraph type="secondary" style={{ marginBottom: 0 }}>
                        {c.summary || L("intel.noSummary")}
                      </Typography.Paragraph>
                    </div>
                  ))}
                </div>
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
        <div style={{ marginBottom: 12, display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <StatsBar
            total={allPayloadEntries.length}
            candidates={payloadCandidates.length}
            approved={allPayloadEntries.length - payloadCandidates.length}
            L={L}
          />
          <SelectAllCheckbox
            candidateCount={payloadCandidates.length}
            selectedKeys={selectedPayloadKeys}
            onToggle={() =>
              setSelectedPayloadKeys((current) =>
                current.length >= payloadCandidates.length
                  ? []
                  : payloadCandidates.map((entry) => entry.entry_id),
              )
            }
            L={L}
          />
          <BatchApproveButton
            selectedCount={selectedPayloadKeys.length}
            onApprove={batchApprovePayloads}
            L={L}
          />
          <BatchRejectButton
            selectedCount={selectedPayloadKeys.length}
            onReject={batchRejectPayloads}
            L={L}
          />
        </div>
        {payloadEntries.length ? (
          <Table
            rowKey="entry_id"
            size="small"
            columns={payloadColumns}
            dataSource={payloadEntries}
            pagination={payloadPagination}
            rowSelection={payloadRowSelection}
            expandable={{
              expandedRowRender: (row) => (
                <div style={{ padding: "4px 8px" }}>
                  <Space size={6} wrap style={{ marginBottom: 8 }}>
                    <Tag color="blue">{row.payload_class}</Tag>
                    {row.name ? <Typography.Text strong>{row.name}</Typography.Text> : null}
                    <CopyButton text={row.value} L={L} />
                  </Space>
                  <div
                    style={{
                      border: "1px solid #f0f0f0",
                      borderRadius: 8,
                      padding: "8px 12px",
                      background: "#fafafa",
                      fontFamily: "SFMono-Regular, Consolas, monospace",
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-all",
                    }}
                  >
                    {row.value}
                  </div>
                </div>
              ),
            }}
          />
        ) : (
          <Empty description={L("intel.emptyPayload")} />
        )}
      </Card>

      <Typography.Paragraph type="secondary" style={{ marginBottom: 0 }}>
        {L("intel.capabilityDesc")}
      </Typography.Paragraph>

      <Card
        title={L("intel.title.evidence")}
        extra={
          <Space wrap>
            <StatusFilter value={evidenceFilter} onChange={setEvidenceFilter} L={L} />
            <Button size="small" icon={<ReloadOutlined />} onClick={refresh}>
              {L("intel.refresh")}
            </Button>
          </Space>
        }
      >
        <Typography.Paragraph type="secondary">
          {L("intel.evidenceDesc")}
        </Typography.Paragraph>
        <div style={{ marginBottom: 12 }}>
          <StatsBar
            total={evidenceEntries.length}
            candidates={evidenceCandidates.length}
            approved={evidenceEntries.length - evidenceCandidates.length}
            L={L}
          />
        </div>
        {evidenceFiltered.length ? (
          <Table
            rowKey="entry_id"
            size="small"
            scroll={{ x: 900 }}
            columns={evidenceColumns}
            dataSource={evidenceFiltered}
            pagination={evidencePagination}
            expandable={{
              expandedRowRender: (row) => (
                <div style={{ padding: "4px 8px", maxWidth: 920 }}>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6 }}>
                    {L("intel.col.verification")}: {row.verification || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6 }}>
                    {L("intel.col.source")}: {row.source_engagement || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 0, wordBreak: "break-word" }}>
                    {L("intel.col.evidenceRefs")}: {(row.evidence_refs || []).join(", ") || L("intel.noSummary")}
                  </Typography.Paragraph>
                </div>
              ),
            }}
          />
        ) : (
          <Empty description={L("intel.emptyEvidence")} />
        )}
      </Card>

      <Card
        title={L("intel.title.probeSpecs")}
        extra={
          <Space wrap>
            <StatusFilter value={probeFilter} onChange={setProbeFilter} L={L} />
            <Button size="small" icon={<ReloadOutlined />} onClick={refresh}>
              {L("intel.refresh")}
            </Button>
          </Space>
        }
      >
        <Typography.Paragraph type="secondary">
          {L("intel.probeSpecDesc")}
        </Typography.Paragraph>
        {probeFiltered.length ? (
          <Table
            rowKey="candidate_id"
            size="small"
            scroll={{ x: 900 }}
            columns={probeColumns}
            dataSource={probeFiltered}
            pagination={probePagination}
            expandable={{
              expandedRowRender: (row) => (
                <div style={{ padding: "4px 8px", maxWidth: 920 }}>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                    {L("intel.col.title")}: {row.probe_template || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6, wordBreak: "break-word" }}>
                    {L("intel.col.markers")}: {(row.verdict_markers || []).join(", ") || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6, wordBreak: "break-word" }}>
                    {L("intel.col.evidenceStandard")}: {row.evidence_standard || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6, wordBreak: "break-word" }}>
                    {L("intel.col.urlHints")}: {(row.url_hint || []).join(", ") || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6, wordBreak: "break-word" }}>
                    {L("intel.col.executor")}: {row.executor
                      ? `${row.executor.kind || "-"} / ${row.executor.method || "GET"} / ${(row.executor.response_markers || []).join(", ")}`
                      : L("intel.noExecutor")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6 }}>
                    {L("intel.col.reason")}: {row.reason || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 0 }}>
                    {L("intel.col.source")}: {row.source_engagement || L("intel.noSummary")}
                  </Typography.Paragraph>
                  {row.validation_errors?.length ? (
                    <Typography.Paragraph type="danger" style={{ marginBottom: 0, marginTop: 6 }}>
                      {L("intel.col.validation")}: {row.validation_errors.join("; ")}
                    </Typography.Paragraph>
                  ) : null}
                </div>
              ),
            }}
          />
        ) : (
          <Empty description={L("intel.emptyProbeSpecs")} />
        )}
      </Card>

      <Card title={L("intel.probeCatalog")}>
        <Typography.Paragraph type="secondary">
          {L("intel.probeCatalogDesc")}
        </Typography.Paragraph>
        {probeCatalogEntries.length ? (
          <Table
            rowKey="key"
            size="small"
            scroll={{ x: 950 }}
            columns={probeCatalogColumns}
            dataSource={probeCatalogEntries}
            pagination={probeCatalogPagination}
            expandable={{
              expandedRowRender: (row) => (
                <div style={{ padding: "4px 8px", maxWidth: 920 }}>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                    {L("intel.col.title")}: {row.title || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6, wordBreak: "break-word" }}>
                    {L("intel.col.markers")}: {(row.verdict_markers || []).join(", ") || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 6, wordBreak: "break-word" }}>
                    {L("intel.col.urlHints")}: {(row.url_hint || []).join(", ") || L("intel.noSummary")}
                  </Typography.Paragraph>
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 0, wordBreak: "break-word" }}>
                    {L("intel.col.executor")}: {row.executor
                      ? `${row.executor.kind || "-"} / ${row.executor.method || "GET"} / ${(row.executor.response_markers || []).join(", ")}`
                      : L("intel.noExecutor")}
                  </Typography.Paragraph>
                </div>
              ),
            }}
          />
        ) : (
          <Empty description={L("intel.emptyProbeSpecs")} />
        )}
      </Card>
    </Space>
  );
}

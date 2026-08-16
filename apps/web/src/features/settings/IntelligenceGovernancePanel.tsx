import { useCallback, useMemo, useState } from "react";

import { useI18n } from "../../i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Button,
  Card,
  Empty,
  Form,
  Input,
  message,
  Popconfirm,
  AutoComplete,
  Space,
  Table,
  Tag,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import { CheckOutlined, CloseOutlined, ReloadOutlined } from "@ant-design/icons";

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

  const cveColumns: ColumnsType<LearnedCveEntry> = useMemo(
    () => [
      { title: L("intel.col.component"), dataIndex: "component", width: 150 },
      {
        title: "CVE",
        key: "cves",
        render: (_, row) =>
          (row.cves || []).map((c) => (
            <div key={c.id}>
              <Tag color="red">{c.id}</Tag>
              <Typography.Text type="secondary" ellipsis={{ tooltip: c.summary }} style={{ maxWidth: 360 }}>
                {c.severity || "-"} · {(c.summary || "").slice(0, 80)}
              </Typography.Text>
            </div>
          )),
      },
      { title: L("intel.col.source"), dataIndex: "source", width: 110 },
      {
        title: L("intel.col.status"),
        dataIndex: "status",
        width: 90,
        render: (v: string) => (v === "approved" ? <Tag color="green">{L("intel.approved")}</Tag> : <Tag>{L("intel.candidate")}</Tag>),
      },
      { title: L("intel.col.learnedAt"), dataIndex: "learned_at", width: 170, render: (v: string) => (v || "").slice(0, 19).replace("T", " ") },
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
      { title: L("intel.col.class"), dataIndex: "payload_class", width: 130 },
      { title: L("intel.col.name"), dataIndex: "name", width: 140 },
      {
        title: L("intel.col.payload"),
        dataIndex: "value",
        ellipsis: { showTitle: false },
        render: (v: string) => (
          <Typography.Text code style={{ maxWidth: 420 }} ellipsis={{ tooltip: v }}>
            {v}
          </Typography.Text>
        ),
      },
      { title: L("intel.col.source"), dataIndex: "source", width: 100 },
      {
        title: L("intel.col.status"),
        dataIndex: "status",
        width: 90,
        render: (v: string) => (v === "approved" ? <Tag color="green">{L("intel.approved")}</Tag> : <Tag>{L("intel.candidate")}</Tag>),
      },
      { title: L("intel.col.learnedAt"), dataIndex: "learned_at", width: 170, render: (v: string) => (v || "").slice(0, 19).replace("T", " ") },
      {
        title: L("intel.col.actions"),
        key: "actions",
        width: 140,
        render: (_, row) => actionButtons(row.entry_id, row.status, approvePayload, rejectPayload, L),
      },
    ],
    [approvePayload, rejectPayload],
  );

  const cveEntries = cveQuery.data?.entries || [];
  const payloadEntries = payloadQuery.data?.entries || [];
  const cveCandidates = cveEntries.filter((e) => (e.status || "candidate") !== "approved");

  return (
    <Space direction="vertical" style={{ width: "100%" }} size="middle">
      <Card
        title={L("intel.title.cve")}
        extra={<Button size="small" icon={<ReloadOutlined />} onClick={refresh}>{L("intel.refresh")}</Button>}
      >
        <Typography.Paragraph type="secondary">
          {L("intel.cveDesc")}
          <Typography.Text code>configs/cve-curated.json</Typography.Text>{L("intel.baselineCve")}
        </Typography.Paragraph>
        {cveEntries.length ? (
          <Table rowKey="entry_id" size="small" columns={cveColumns} dataSource={cveEntries} pagination={{ pageSize: 8 }} />
        ) : (
          <Empty description={L("intel.emptyCve")} />
        )}
        {cveCandidates.length > 0 && (
          <Typography.Text type="warning">{L("intel.pendingCount", { count: cveCandidates.length })}</Typography.Text>
        )}
      </Card>

      <Card
        title={L("intel.title.payload")}
        extra={<Button size="small" icon={<ReloadOutlined />} onClick={refresh}>{L("intel.refresh")}</Button>}
      >
        <Typography.Paragraph type="secondary">
          {L("intel.payloadDesc")}
          <Typography.Text code>configs/payload-library.json</Typography.Text>{L("intel.baselinePayload")}
        </Typography.Paragraph>
        <Space.Compact style={{ width: "100%", marginBottom: 12 }}>
          <AutoComplete
            value={payloadClass}
            onChange={setPayloadClass}
            style={{ width: 220 }}
            options={["sqli", "xss", "command_injection", "ssti", "path_traversal", "lfi", "xxe", "ssrf", "open_redirect", "file_upload", "idor", "jwt_none"].map((c) => ({ value: c }))}
            placeholder={L("intel.placeholderClass")}
          />
          <Input
            placeholder={L("intel.placeholderPayload")}
            value={payloadValue}
            onChange={(e) => setPayloadValue(e.target.value)}
            onPressEnter={submitPayload}
          />
          <Button type="primary" onClick={submitPayload}>{L("intel.submitCandidate")}</Button>
        </Space.Compact>
        {payloadEntries.length ? (
          <Table rowKey="entry_id" size="small" columns={payloadColumns} dataSource={payloadEntries} pagination={{ pageSize: 8 }} />
        ) : (
          <Empty description={L("intel.emptyPayload")} />
        )}
      </Card>
    </Space>
  );
}




import { useCallback, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Button,
  Card,
  Empty,
  Form,
  Input,
  message,
  Popconfirm,
  Select,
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
) {
  if (status === "approved") {
    return <Tag color="green">已批准</Tag>;
  }
  return (
    <Space>
      <Popconfirm title="批准后写入基线，确定？" onConfirm={() => onApprove(entryId)}>
        <Button size="small" type="primary" icon={<CheckOutlined />}>
          批准
        </Button>
      </Popconfirm>
      <Popconfirm title="拒绝并移除该候选？" onConfirm={() => onReject(entryId)}>
        <Button size="small" danger icon={<CloseOutlined />}>
          拒绝
        </Button>
      </Popconfirm>
    </Space>
  );
}

export function IntelligenceGovernancePanel() {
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
        message.success("已写入 CVE 基线");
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
        message.success("候选已移除");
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
        message.success("已写入 Payload 基线");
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
        message.success("候选已移除");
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
      message.warning("Payload 值不能为空");
      return;
    }
    try {
      await api.submitLearnedPayload({ payload_class: payloadClass, value });
      message.success("已提交为候选，等待审批");
      setPayloadValue("");
      refresh();
    } catch (e) {
      message.error(String(e));
    }
  }, [payloadClass, payloadValue, refresh]);

  const cveColumns: ColumnsType<LearnedCveEntry> = useMemo(
    () => [
      { title: "组件", dataIndex: "component", width: 150 },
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
      { title: "来源", dataIndex: "source", width: 110 },
      {
        title: "状态",
        dataIndex: "status",
        width: 90,
        render: (v: string) => (v === "approved" ? <Tag color="green">已批准</Tag> : <Tag>候选</Tag>),
      },
      { title: "学习时间", dataIndex: "learned_at", width: 170, render: (v: string) => (v || "").slice(0, 19).replace("T", " ") },
      {
        title: "操作",
        key: "actions",
        width: 140,
        render: (_, row) => actionButtons(row.entry_id, row.status, approveCve, rejectCve),
      },
    ],
    [approveCve, rejectCve],
  );

  const payloadColumns: ColumnsType<LearnedPayloadEntry> = useMemo(
    () => [
      { title: "漏洞类", dataIndex: "payload_class", width: 130 },
      { title: "名称", dataIndex: "name", width: 140 },
      {
        title: "Payload",
        dataIndex: "value",
        ellipsis: { showTitle: false },
        render: (v: string) => (
          <Typography.Text code style={{ maxWidth: 420 }} ellipsis={{ tooltip: v }}>
            {v}
          </Typography.Text>
        ),
      },
      { title: "来源", dataIndex: "source", width: 100 },
      {
        title: "状态",
        dataIndex: "status",
        width: 90,
        render: (v: string) => (v === "approved" ? <Tag color="green">已批准</Tag> : <Tag>候选</Tag>),
      },
      { title: "学习时间", dataIndex: "learned_at", width: 170, render: (v: string) => (v || "").slice(0, 19).replace("T", " ") },
      {
        title: "操作",
        key: "actions",
        width: 140,
        render: (_, row) => actionButtons(row.entry_id, row.status, approvePayload, rejectPayload),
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
        title="CVE 学习候选"
        extra={<Button size="small" icon={<ReloadOutlined />} onClick={refresh}>刷新</Button>}
      >
        <Typography.Paragraph type="secondary">
          外部 CVE 情报命中的新组件→版本→CVE 映射自动沉淀为候选；批准后写入
          <Typography.Text code>configs/cve-curated.json</Typography.Text>基线。
        </Typography.Paragraph>
        {cveEntries.length ? (
          <Table rowKey="entry_id" size="small" columns={cveColumns} dataSource={cveEntries} pagination={{ pageSize: 8 }} />
        ) : (
          <Empty description="暂无 CVE 学习候选（外部情报命中新映射后自动出现）" />
        )}
        {cveCandidates.length > 0 && (
          <Typography.Text type="warning">有 {cveCandidates.length} 个候选待审批</Typography.Text>
        )}
      </Card>

      <Card
        title="Payload 学习候选"
        extra={<Button size="small" icon={<ReloadOutlined />} onClick={refresh}>刷新</Button>}
      >
        <Typography.Paragraph type="secondary">
          运行时验证有效的新 payload 可提交为候选；批准后写入
          <Typography.Text code>configs/payload-library.json</Typography.Text>基线，后续生成直接包含。
        </Typography.Paragraph>
        <Space.Compact style={{ width: "100%", marginBottom: 12 }}>
          <Select
            value={payloadClass}
            onChange={setPayloadClass}
            style={{ width: 180 }}
            options={["sqli", "xss", "command_injection", "ssti", "path_traversal", "lfi", "xxe", "ssrf", "open_redirect", "file_upload", "idor", "jwt_none"].map((c) => ({ value: c, label: c }))}
          />
          <Input
            placeholder="输入经目标验证有效的 payload 值"
            value={payloadValue}
            onChange={(e) => setPayloadValue(e.target.value)}
            onPressEnter={submitPayload}
          />
          <Button type="primary" onClick={submitPayload}>提交候选</Button>
        </Space.Compact>
        {payloadEntries.length ? (
          <Table rowKey="entry_id" size="small" columns={payloadColumns} dataSource={payloadEntries} pagination={{ pageSize: 8 }} />
        ) : (
          <Empty description="暂无 Payload 学习候选" />
        )}
      </Card>
    </Space>
  );
}

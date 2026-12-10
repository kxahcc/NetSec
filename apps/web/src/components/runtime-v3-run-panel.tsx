import { Alert, Card, Descriptions, Empty, List, Space, Tabs, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";

import { api } from "../api";
import { formatTimestamp } from "../product/time-format";
import type { AgentRuntimeTask, RuntimeV3RunViewModel } from "../types";

const { Paragraph, Text } = Typography;

export function runtimeV3RunIdForTask(task: AgentRuntimeTask | null | undefined): string {
  const metadata = task?.metadata;
  const value = metadata && typeof metadata === "object"
    ? (metadata as Record<string, unknown>).runtime_v3_run_id
    : "";
  return typeof value === "string" ? value : "";
}

function statusTone(status: string): string {
  if (status === "succeeded") return "green";
  if (status === "partial" || status === "paused") return "orange";
  if (status === "failed" || status === "cancelled") return "red";
  return "blue";
}

export function RuntimeV3RunPanel({ runId }: { runId: string }) {
  const query = useQuery({
    queryKey: ["runtime-v3-run-view", runId],
    queryFn: () => api.runtimeV3Run(runId) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: (query) =>
      query.state.data?.summary.status === "running" ? 2500 : false,
    refetchIntervalInBackground: true,
  });
  if (!runId) return null;
  if (query.isLoading) {
    return <Card size="small" loading title="Runtime V3" />;
  }
  if (query.isError || !query.data) {
    return (
      <Card size="small" title="Runtime V3">
        <Alert type="warning" showIcon message="Runtime V3 projection is unavailable for this task." />
      </Card>
    );
  }
  const view = query.data;
  const tabs = [
    {
      key: "timeline",
      label: `Timeline (${view.timeline.length})`,
      children: (
        <List
          size="small"
          dataSource={[...view.timeline].reverse()}
          renderItem={(event) => (
            <List.Item>
              <Space direction="vertical" size={2}>
                <Text strong>{event.sequence}. {event.event_type}</Text>
                <Text type="secondary">{event.actor} · {formatTimestamp(event.occurred_at)}</Text>
                {event.summary ? <Text>{event.summary}</Text> : null}
              </Space>
            </List.Item>
          )}
        />
      ),
    },
    {
      key: "evidence",
      label: `Evidence (${view.evidence.length})`,
      children: view.evidence.length ? (
        <List
          size="small"
          dataSource={view.evidence}
          renderItem={(item) => (
            <List.Item>
              <Space direction="vertical" size={2}>
                <Text strong>{item.evidence_id}</Text>
                <Text type="secondary">{item.kind} · {item.target}</Text>
                <Text>{item.summary}</Text>
              </Space>
            </List.Item>
          )}
        />
      ) : <Empty description="No evidence" />,
    },
    {
      key: "artifacts",
      label: `Artifacts (${view.artifacts.length})`,
      children: view.artifacts.length ? (
        <List
          size="small"
          dataSource={view.artifacts}
          renderItem={(item) => (
            <List.Item>
              <Space direction="vertical" size={2}>
                <Text strong>{item.artifact_id}</Text>
                <Text type="secondary">{item.media_type} · {item.size} bytes</Text>
                <Text code>{item.sha256}</Text>
                <Text>{item.summary}</Text>
              </Space>
            </List.Item>
          )}
        />
      ) : <Empty description="No artifacts" />,
    },
    {
      key: "report",
      label: `Report (${view.report.status})`,
      children: view.report.markdown ? (
        <Paragraph>
          <pre style={{ whiteSpace: "pre-wrap", margin: 0 }}>{view.report.markdown}</pre>
        </Paragraph>
      ) : <Empty description={view.report.status === "pending" ? "Report pending" : "No report"} />,
    },
  ];
  return (
    <Card
      size="small"
      title="Runtime V3"
      extra={<Tag color={statusTone(view.summary.status)}>{view.summary.status}</Tag>}
      className="span-12"
    >
      <Descriptions size="small" column={4}>
        <Descriptions.Item label="Run">{view.summary.run_id}</Descriptions.Item>
        <Descriptions.Item label="Turns">{view.summary.turn_count}</Descriptions.Item>
        <Descriptions.Item label="Evidence">{view.summary.evidence_count}</Descriptions.Item>
        <Descriptions.Item label="Revision">{view.summary.revision}</Descriptions.Item>
      </Descriptions>
      <Paragraph type="secondary">{view.summary.objective}</Paragraph>
      <Tabs items={tabs} />
    </Card>
  );
}

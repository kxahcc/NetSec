import { Alert, Button, Card, Descriptions, Empty, List, Popconfirm, Space, Tabs, Tag, Typography } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";

import { api, streamRuntimeV3Events } from "../api";
import { formatTimestamp } from "../product/time-format";
import type { AgentRuntimeTask, RuntimeV3RunViewModel } from "../types";

const { Paragraph, Text } = Typography;

export function runtimeV3RunIdForTask(task: AgentRuntimeTask | null | undefined): string {
  if (task?.runtime_v3_run_id) return task.runtime_v3_run_id;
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

function downloadRunReportMarkdown(runId: string, markdown: string): void {
  const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `${runId}-report.md`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function RuntimeV3RunPanel({ runId }: { runId: string }) {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ["runtime-v3-run-view", runId],
    queryFn: () => api.runtimeV3Run(runId) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: (query) =>
      ["planned", "running", "paused"].includes(String(query.state.data?.summary.status || ""))
        ? 2500
        : false,
    refetchIntervalInBackground: true,
  });
  useEffect(() => {
    const status = query.data?.summary.status;
    if (!runId || !query.data || !status || !["planned", "running", "paused"].includes(status)) return undefined;
    const controller = new AbortController();
    void streamRuntimeV3Events(
      runId,
      query.data.summary.revision,
      () => {
        void queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view", runId] });
      },
      controller.signal,
    );
    return () => controller.abort();
  }, [query.data?.summary.status, queryClient, runId]);
  const control = useMutation({
    mutationFn: async (operation: "pause" | "resume" | "cancel") => {
      if (operation === "pause") return api.pauseRuntimeV3Run(runId);
      if (operation === "resume") return api.resumeRuntimeV3Run(runId);
      return api.cancelRuntimeV3Run(runId);
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view", runId] });
    },
  });
  const approval = useMutation({
    mutationFn: async ({ approvalId, approved }: { approvalId: string; approved: boolean }) =>
      api.decideRuntimeV3Approval(runId, approvalId, approved),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["runtime-v3-run-view", runId] });
    },
  });
  const artifactDownload = useMutation({
    mutationFn: (artifactId: string) =>
      api.downloadRuntimeV3Artifact(runId, artifactId),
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
  const isPaused = view.summary.status === "paused";
  const isActive = ["planned", "running"].includes(view.summary.status);
  const pendingApprovals = view.approvals.filter((item) => item.status === "pending");
  const promptTokens = Number(view.summary.prompt_tokens || 0);
  const cachedTokens = Number(view.summary.cached_prompt_tokens || 0);
  const cacheRate = promptTokens ? Math.round((cachedTokens / promptTokens) * 1000) / 10 : 0;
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
            <List.Item
              actions={item.artifact_id ? [
                <Button
                  key="evidence-artifact"
                  size="small"
                  loading={artifactDownload.isPending}
                  onClick={() => artifactDownload.mutate(item.artifact_id)}
                >
                  Download artifact
                </Button>,
              ] : undefined}
            >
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
      key: "execution",
      label: `Execution (${view.actions.length}/${view.observations.length})`,
      children: (
        <Space direction="vertical" size={12} style={{ width: "100%" }}>
          <List
            size="small"
            header={<Text strong>Actions</Text>}
            locale={{ emptyText: "No actions" }}
            dataSource={view.actions}
            renderItem={(item) => (
              <List.Item>
                <Space direction="vertical" size={2}>
                  <Text strong>{item.kind} · {item.status}</Text>
                  <Text type="secondary">{item.summary}</Text>
                  <Text type="secondary">{formatTimestamp(item.occurred_at)}</Text>
                </Space>
              </List.Item>
            )}
          />
          <List
            size="small"
            header={<Text strong>Observations</Text>}
            locale={{ emptyText: "No observations" }}
            dataSource={view.observations}
            renderItem={(item) => (
              <List.Item>
                <Space direction="vertical" size={2}>
                  <Text strong>{item.kind} · {item.status}</Text>
                  <Text>{item.summary}</Text>
                  <Text type="secondary">{item.trust_level} · {item.target}</Text>
                </Space>
              </List.Item>
            )}
          />
          <List
            size="small"
            header={<Text strong>Claims</Text>}
            locale={{ emptyText: "No claims" }}
            dataSource={view.claims}
            renderItem={(item) => (
              <List.Item>
                <Space direction="vertical" size={2}>
                  <Text strong>Step {item.step}</Text>
                  <Text>{item.summary}</Text>
                  <Text type="secondary">Evidence: {item.evidence_ids.join(", ") || "none"}</Text>
                </Space>
              </List.Item>
            )}
          />
        </Space>
      ),
    },
    {
      key: "judgement",
      label: `Judgement (${view.findings.length})`,
      children: (
        <Space direction="vertical" size="middle" style={{ width: "100%" }}>
          {view.findings.length ? (
            <List
              size="small"
              header={<Text strong>Canonical findings</Text>}
              dataSource={view.findings}
              renderItem={(item) => (
                <List.Item>
                  <Space direction="vertical" size={2}>
                    <Text strong>{item.title || item.finding_id}</Text>
                    <Text>{item.summary}</Text>
                    <Text type="secondary">Evidence: {item.evidence_ids.join(", ")}</Text>
                    <Text type="secondary">Verdicts: {item.verdict_ids.join(", ")}</Text>
                    {item.aliases.length ? (
                      <Text type="secondary">Aliases: {item.aliases.join(", ")}</Text>
                    ) : null}
                  </Space>
                </List.Item>
              )}
            />
          ) : <Empty description="No accepted findings" />}
          <List
            size="small"
            header={<Text strong>Claims and verdicts</Text>}
            dataSource={view.verdicts}
            locale={{ emptyText: "No claim verdicts" }}
            renderItem={(item) => (
              <List.Item>
                <Space direction="vertical" size={2}>
                  <Text strong>{item.status} · {item.verdict_id}</Text>
                  <Text type="secondary">Claim: {item.claim_id}</Text>
                  <Text>{item.reason || "No verdict reason recorded"}</Text>
                </Space>
              </List.Item>
            )}
          />
        </Space>
      ),
    },
    {
      key: "approvals",
      label: `Approvals (${pendingApprovals.length})`,
      children: view.approvals.length ? (
        <List
          size="small"
          dataSource={view.approvals}
          renderItem={(item) => (
            <List.Item
              actions={item.status === "pending" ? [
                <Button
                  key="approve"
                  size="small"
                  type="primary"
                  loading={approval.isPending}
                  onClick={() => approval.mutate({ approvalId: item.approval_id, approved: true })}
                >
                  Approve
                </Button>,
                <Button
                  key="reject"
                  size="small"
                  danger
                  loading={approval.isPending}
                  onClick={() => approval.mutate({ approvalId: item.approval_id, approved: false })}
                >
                  Reject
                </Button>,
              ] : []}
            >
              <Space direction="vertical" size={2}>
                <Space>
                  <Tag color={item.status === "approved" ? "green" : item.status === "pending" ? "orange" : "red"}>
                    {item.status}
                  </Tag>
                  <Text strong>{item.approval_id}</Text>
                </Space>
                <Text type="secondary">{item.risk || "risk unknown"} · {item.target || "target unavailable"}</Text>
                <Text type="secondary">Action: {item.action_id || item.action_sha256.slice(0, 16)}</Text>
                <Text type="secondary">Scope: {item.scope_hash || "unavailable"}</Text>
                <Text type="secondary">Expires: {item.expires_at ? formatTimestamp(item.expires_at) : "no expiry"}</Text>
              </Space>
            </List.Item>
          )}
        />
      ) : <Empty description="No approvals" />,
    },
    {
      key: "evaluator",
      label: `Evaluator (${view.evaluator_feedback.length})`,
      children: view.evaluator_feedback.length ? (
        <List
          size="small"
          dataSource={[...view.evaluator_feedback].reverse()}
          renderItem={(item) => (
            <List.Item>
              <Space direction="vertical" size={2}>
                <Space>
                  <Tag color={item.status === "accepted" ? "green" : item.status === "rejected" ? "red" : "orange"}>
                    {item.status}
                  </Tag>
                  <Text strong>{item.submission_id || `event ${item.sequence}`}</Text>
                  {item.score !== null ? <Text type="secondary">Score: {item.score}</Text> : null}
                </Space>
                <Text>{item.message || "No evaluator message"}</Text>
              </Space>
            </List.Item>
          )}
        />
      ) : <Empty description="No evaluator feedback" />,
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
                <Button
                  size="small"
                  loading={artifactDownload.isPending}
                  onClick={() => artifactDownload.mutate(item.artifact_id)}
                >
                  Download
                </Button>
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
        <Space direction="vertical" style={{ width: "100%" }}>
          {view.report.status === "final" ? (
            <Button onClick={() => downloadRunReportMarkdown(runId, view.report.markdown)}>
              Download Markdown
            </Button>
          ) : null}
          <Paragraph>
            <pre style={{ whiteSpace: "pre-wrap", margin: 0 }}>{view.report.markdown}</pre>
          </Paragraph>
        </Space>
      ) : <Empty description={view.report.status === "pending" ? "Report pending" : "No report"} />,
    },
  ];
  return (
    <Card
      size="small"
      title="Runtime V3"
      extra={(
        <Space>
          <Tag color={statusTone(view.summary.status)}>{view.summary.status}</Tag>
          {isActive ? (
            <Button size="small" loading={control.isPending} onClick={() => control.mutate("pause")}>Pause</Button>
          ) : null}
          {isPaused ? (
            <Button size="small" type="primary" loading={control.isPending} onClick={() => control.mutate("resume")}>Resume</Button>
          ) : null}
          {isActive || isPaused ? (
            <Popconfirm title="Cancel this run?" onConfirm={() => control.mutate("cancel")}>
              <Button size="small" danger loading={control.isPending}>Cancel</Button>
            </Popconfirm>
          ) : null}
        </Space>
      )}
      className="span-12"
    >
      <Descriptions size="small" column={4}>
        <Descriptions.Item label="Run">{view.summary.run_id}</Descriptions.Item>
        <Descriptions.Item label="Turns">{view.summary.turn_count}</Descriptions.Item>
        <Descriptions.Item label="Evidence">{view.summary.evidence_count}</Descriptions.Item>
        <Descriptions.Item label="Revision">{view.summary.revision}</Descriptions.Item>
        <Descriptions.Item label="Model calls">{view.summary.model_calls || 0}</Descriptions.Item>
        <Descriptions.Item label="Prompt tokens">{promptTokens}</Descriptions.Item>
        <Descriptions.Item label="Cache">{cacheRate}%</Descriptions.Item>
        <Descriptions.Item label="Estimated cost">${Number(view.summary.estimated_cost_usd || 0).toFixed(4)}</Descriptions.Item>
        <Descriptions.Item label="Contract failures">{view.summary.contract_failure_count || 0}</Descriptions.Item>
        <Descriptions.Item label="Duplicate actions">{view.summary.duplicate_action_count || 0}</Descriptions.Item>
        <Descriptions.Item label="Role">{view.summary.agent_role || "—"}</Descriptions.Item>
        <Descriptions.Item label="Environment">{view.summary.environment_id || "—"}</Descriptions.Item>
        <Descriptions.Item label="Environment kind">{view.summary.environment_kind || "—"}</Descriptions.Item>
        <Descriptions.Item label="Capability packs">{(view.summary.capability_packs || []).join(", ") || "—"}</Descriptions.Item>
        <Descriptions.Item label="Adapter">{view.summary.adapter_id || "—"}</Descriptions.Item>
        <Descriptions.Item label="Resource scope">{(view.summary.resource_scope_targets || []).join(", ") || "—"}</Descriptions.Item>
        <Descriptions.Item label="Task package">{view.summary.task_package || "—"}</Descriptions.Item>
      </Descriptions>
      <Paragraph type="secondary">{view.summary.objective}</Paragraph>
      {control.isError ? <Alert type="error" showIcon message={(control.error as Error).message} /> : null}
      {approval.isError ? <Alert type="error" showIcon message={(approval.error as Error).message} /> : null}
      {artifactDownload.isError ? <Alert type="error" showIcon message={(artifactDownload.error as Error).message} /> : null}
      <Tabs items={tabs} />
    </Card>
  );
}

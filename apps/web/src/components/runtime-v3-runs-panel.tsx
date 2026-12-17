import { Card, Empty, List, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../api";
import type { RuntimeV3RunSummary } from "../types";
import { RuntimeV3RunComposer } from "./runtime-v3-run-composer";
import { RuntimeV3RunPanel } from "./runtime-v3-run-panel";

const { Text } = Typography;

function statusTone(status: string): string {
  if (status === "succeeded") return "green";
  if (status === "partial" || status === "paused") return "orange";
  if (status === "failed" || status === "cancelled") return "red";
  return "blue";
}

export function RuntimeV3RunsPanel({
  engagementId,
  showComposer = true,
}: {
  engagementId?: string;
  showComposer?: boolean;
}) {
  const [selectedRunId, setSelectedRunId] = useState("");
  const query = useQuery({
    queryKey: ["runtime-v3-runs", engagementId || "all"],
    queryFn: () =>
      api.runtimeV3Runs(100, engagementId) as Promise<RuntimeV3RunSummary[]>,
    refetchInterval: 3000,
  });
  const runs = useMemo(() => query.data || [], [query.data]);

  useEffect(() => {
    if (!runs.length) {
      if (selectedRunId) setSelectedRunId("");
      return;
    }
    if (!selectedRunId || !runs.some((run) => run.run_id === selectedRunId)) {
      setSelectedRunId(runs[0].run_id);
    }
  }, [runs, selectedRunId]);

  return (
    <Space className="span-12 runtime-v3-runs-panel" direction="vertical" size={12} style={{ width: "100%" }}>
      {engagementId && showComposer ? (
        <RuntimeV3RunComposer
          engagementId={engagementId}
          onCreated={(runId) => setSelectedRunId(runId)}
        />
      ) : null}
      <Card size="small" title={`Runtime V3 Runs (${runs.length})`} className="span-12">
        {runs.length ? (
          <List
            size="small"
            dataSource={runs}
            renderItem={(run) => (
              <List.Item
                onClick={() => setSelectedRunId(run.run_id)}
                style={{
                  cursor: "pointer",
                  background: run.run_id === selectedRunId ? "rgba(22,119,255,0.08)" : undefined,
                }}
              >
                <Space direction="vertical" size={2} style={{ width: "100%" }}>
                  <Space wrap>
                    <Tag color={statusTone(run.status)}>{run.status}</Tag>
                    <Text strong>{run.objective}</Text>
                  </Space>
                  <Text type="secondary">
                    {run.task_type} · {run.turn_count} turns · {run.evidence_count} evidence · {run.run_id}
                  </Text>
                  {run.terminal_reason ? <Text type="secondary">Terminal: {run.terminal_reason}</Text> : null}
                </Space>
              </List.Item>
            )}
          />
        ) : <Empty description="No Runtime V3 runs" />}
      </Card>
      {selectedRunId ? <RuntimeV3RunPanel runId={selectedRunId} /> : null}
    </Space>
  );
}

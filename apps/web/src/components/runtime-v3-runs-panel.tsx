import { ReloadOutlined, ThunderboltOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Skeleton, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../api";
import { useI18n } from "../i18n";
import type { RuntimeV3RunSummary } from "../types";
import { PagedItems } from "./paged-items";
import {
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
} from "./runtime-v3-format";
import { RuntimeV3RunPanel } from "./runtime-v3-run-panel";

const { Paragraph, Text } = Typography;

export function RuntimeV3RunsPanel({
  projectId,
  selectedRunId: controlledRunId,
  onSelectRun,
}: {
  projectId?: string;
  selectedRunId?: string;
  onSelectRun?: (runId: string) => void;
}) {
  const { L } = useI18n();
  const [internalSelectedRunId, setInternalSelectedRunId] = useState("");
  const selectedRunId = controlledRunId || internalSelectedRunId;
  const selectRun = (runId: string) => {
    if (!controlledRunId) setInternalSelectedRunId(runId);
    onSelectRun?.(runId);
  };
  const query = useQuery({
    queryKey: ["runtime-v3-runs", projectId || "all"],
    queryFn: () =>
      api.runtimeV3Runs(100, projectId) as Promise<RuntimeV3RunSummary[]>,
    refetchInterval: 4000,
  });
  const runs = useMemo(() => query.data || [], [query.data]);
  const metrics = useMemo(() => {
    const active = runs.filter((run) => ["planned", "running"].includes(run.status)).length;
    const evidence = runs.reduce((total, run) => total + run.evidence_count, 0);
    const finalReports = runs.filter((run) => run.report_status === "final").length;
    return { active, evidence, finalReports };
  }, [runs]);

  useEffect(() => {
    if (controlledRunId) return;
    if (!runs.length) {
      if (internalSelectedRunId) setInternalSelectedRunId("");
      return;
    }
    if (!internalSelectedRunId || !runs.some((run) => run.run_id === internalSelectedRunId)) {
      setInternalSelectedRunId(runs[0].run_id);
    }
  }, [controlledRunId, internalSelectedRunId, runs]);

  return (
    <div className="span-12 runtime-v3-runs-panel">
      <section className="panel runtime-v3-runs-section">
        <div className="panel-head runtime-v3-runs-head">
          <div>
            <p className="eyebrow">{L("runtimeV3.runs.eyebrow")}</p>
            <h2>{L("runtimeV3.runs.title")}</h2>
          </div>
          <Space wrap>
            <Button
              icon={<ReloadOutlined />}
              loading={query.isFetching}
              onClick={() => void query.refetch()}
            >
              {L("runtimeV3.runs.refresh")}
            </Button>
          </Space>
        </div>
        <Paragraph type="secondary" className="runtime-v3-section-description">
          {L("runtimeV3.runs.description")}
        </Paragraph>
        <div className="runtime-v3-metric-strip">
          <div className="runtime-v3-metric">
            <span>{L("runtimeV3.runs.total")}</span>
            <strong>{runs.length}</strong>
          </div>
          <div className="runtime-v3-metric">
            <span>{L("runtimeV3.runs.active")}</span>
            <strong>{metrics.active}</strong>
          </div>
          <div className="runtime-v3-metric">
            <span>{L("runtimeV3.runs.evidence")}</span>
            <strong>{metrics.evidence}</strong>
          </div>
          <div className="runtime-v3-metric">
            <span>{L("runtimeV3.runs.finalReports")}</span>
            <strong>{metrics.finalReports}</strong>
          </div>
        </div>

        {query.isLoading ? (
          <div className="runtime-v3-runs-layout">
            <Skeleton active paragraph={{ rows: 5 }} />
            <Skeleton active paragraph={{ rows: 8 }} />
          </div>
        ) : query.isError ? (
          <Alert
            type="error"
            showIcon
            title={L("runtimeV3.runs.loadFailed")}
            description={(query.error as Error)?.message}
          />
        ) : (
          <div className="runtime-v3-runs-layout">
            {runs.length ? (
              <PagedItems
                items={runs}
                pageSize={12}
                className="runtime-v3-run-list"
                pagerClassName="product-list-pager"
                resetKey={projectId || ""}
                getKey={(run) => run.run_id}
                renderItem={(run) => {
                  const selected = run.run_id === selectedRunId;
                  return (
                    <button
                      type="button"
                      role="listitem"
                      aria-pressed={selected}
                      className={`runtime-v3-run-card${selected ? " selected" : ""}`}
                      onClick={() => selectRun(run.run_id)}
                    >
                      <span className="runtime-v3-run-card-top">
                        <Tag color={runtimeV3StatusTone(run.status)}>
                          {runtimeV3StatusLabel(L, run.status)}
                        </Tag>
                        <span className="runtime-v3-run-type">
                          {runtimeV3TaskTypeLabel(L, run.task_type)}
                        </span>
                        {selected ? (
                          <span className="runtime-v3-run-selected">
                            {L("runtimeV3.runs.selected")}
                          </span>
                        ) : null}
                      </span>
                      <strong className="runtime-v3-run-card-title">
                        {run.objective || run.run_id}
                      </strong>
                      <span className="runtime-v3-run-card-metrics">
                        <span>{L("runtimeV3.runs.turns", { count: run.turn_count })}</span>
                        <span>{L("runtimeV3.runs.evidenceCount", { count: run.evidence_count })}</span>
                        <span>{L("runtimeV3.runs.observationsCount", { count: run.observation_count })}</span>
                      </span>
                      <span className="runtime-v3-run-card-footer">
                        <code>{run.run_id}</code>
                        <Tag color={runtimeV3ReportStatusTone(run.report_status)}>
                          {runtimeV3ReportStatusLabel(L, run.report_status)}
                        </Tag>
                      </span>
                    </button>
                  );
                }}
              />
            ) : (
              <div className="runtime-v3-run-list">
                <div className="runtime-v3-empty-state">
                  <Empty
                    image={Empty.PRESENTED_IMAGE_SIMPLE}
                    description={(
                      <span>
                        <strong>{L("runtimeV3.runs.emptyTitle")}</strong>
                        <Text type="secondary">{L("runtimeV3.runs.emptyHint")}</Text>
                      </span>
                    )}
                  />
                </div>
              </div>
            )}
            <div className="runtime-v3-run-detail-column">
              {selectedRunId ? (
                <RuntimeV3RunPanel runId={selectedRunId} />
              ) : (
                <div className="panel runtime-v3-run-placeholder">
                  <ThunderboltOutlined className="runtime-v3-placeholder-icon" />
                  <strong>{L("runtimeV3.runs.selectHint")}</strong>
                  <Text type="secondary">{L("runtimeV3.runs.emptyHint")}</Text>
                </div>
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}

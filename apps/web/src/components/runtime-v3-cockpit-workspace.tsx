import {
  CheckCircleOutlined,
  ClockCircleOutlined,
  FileTextOutlined,
  FolderOpenOutlined,
  ReloadOutlined,
  SettingOutlined,
  ThunderboltOutlined,
} from "@ant-design/icons";
import { Alert, Button, Descriptions, Empty, Select, Skeleton, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState, type ReactNode } from "react";

import { api } from "../api";
import { useI18n } from "../i18n";
import { formatTimestamp } from "../product/time-format";
import type {
  Mission,
  RuntimeV3Observation,
  RuntimeV3RunSummary,
  RuntimeV3RunViewModel,
} from "../types";
import { RuntimeV3RunComposer } from "./runtime-v3-run-composer";
import { statusLabel } from "./agent-conversation-labels";
import {
  runtimeV3CachePercent,
  runtimeV3EnvironmentKindLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3ObservationStatusLabel,
  runtimeV3ObservationSummary,
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
} from "./runtime-v3-format";

const { Paragraph, Text } = Typography;

type RuntimeV3CockpitWorkspaceProps = {
  engagementId: string;
  linkedRunId?: string;
  mission?: Mission | null;
  conversationTitle?: string;
  modelConfigured?: boolean;
  modelLabel?: string;
  accessLabel?: string;
  planningStream?: { active: boolean; text?: string };
  onOpenWorkspace?: (workspace: string) => void;
  onRefresh?: () => void;
};

function targetLabel(mission: Mission | null | undefined): string {
  const target = mission?.target;
  if (!target) return "";
  return [target.url, target.ip, target.domain, target.service]
    .filter(Boolean)
    .join(" · ");
}

function observationTone(status: string): "success" | "processing" | "warning" | "error" | "default" {
  if (status === "ok") return "success";
  if (status === "pending") return "processing";
  if (status === "blocked" || status === "baseline_required") return "warning";
  if (status === "error" || status === "failed") return "error";
  return "default";
}

function tagColor(tone: "success" | "processing" | "warning" | "error" | "default"): string {
  if (tone === "success") return "green";
  if (tone === "processing") return "blue";
  if (tone === "warning") return "orange";
  if (tone === "error") return "red";
  return "default";
}

function uniqueRecentObservations(observations: RuntimeV3Observation[]): RuntimeV3Observation[] {
  const seen = new Set<string>();
  return [...observations]
    .reverse()
    .filter((item) => {
      const key = `${item.kind}|${item.status}|${item.target}|${item.summary}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .slice(0, 7)
    .reverse();
}

function reportExcerpt(markdown: string): string {
  return markdown
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/[#>*_`~-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 720);
}

export function RuntimeV3CockpitWorkspace({
  engagementId,
  linkedRunId,
  mission,
  conversationTitle,
  modelConfigured = true,
  modelLabel,
  accessLabel,
  planningStream,
  onOpenWorkspace,
  onRefresh,
}: RuntimeV3CockpitWorkspaceProps) {
  const { L } = useI18n();
  const [selectedRunId, setSelectedRunId] = useState(linkedRunId || "");

  const runsQuery = useQuery({
    queryKey: ["runtime-v3-runs", engagementId || "all"],
    queryFn: () => api.runtimeV3Runs(100, engagementId) as Promise<RuntimeV3RunSummary[]>,
    enabled: Boolean(engagementId),
    refetchInterval: 4000,
  });
  const runs = useMemo(() => runsQuery.data || [], [runsQuery.data]);

  useEffect(() => {
    if (!runs.length) {
      if (selectedRunId) setSelectedRunId("");
      return;
    }
    if (selectedRunId && runs.some((run) => run.run_id === selectedRunId)) return;
    const linked = linkedRunId
      ? runs.find((run) => run.run_id === linkedRunId)
      : undefined;
    const active = runs.find((run) => ["planned", "running", "paused"].includes(run.status));
    setSelectedRunId(linked?.run_id || active?.run_id || runs[0].run_id);
  }, [linkedRunId, runs, selectedRunId]);

  const selectedRun = runs.find((run) => run.run_id === selectedRunId) || null;
  const viewQuery = useQuery({
    queryKey: ["runtime-v3-run-view", selectedRunId],
    queryFn: () => api.runtimeV3Run(selectedRunId) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(selectedRunId),
    retry: false,
    refetchInterval: selectedRun && ["planned", "running", "paused"].includes(selectedRun.status)
      ? 2500
      : false,
    refetchIntervalInBackground: true,
  });
  const view = viewQuery.data || null;
  const summary = view?.summary || selectedRun;
  const progress = useMemo(
    () => uniqueRecentObservations(view?.observations || []),
    [view?.observations],
  );
  const recentRuns = runs.slice(0, 6);
  const reportReady = view?.report.status === "final" && Boolean(view.report.markdown);
  const cacheRate = summary
    ? runtimeV3CachePercent(
        Number(summary.prompt_tokens || 0),
        Number(summary.cached_prompt_tokens || 0),
        summary.cache_hit_rate,
      )
    : 0;
  const missionTarget = targetLabel(mission) || (summary?.scope_targets || []).join(" · ");
  const missionTitle = mission?.title || summary?.objective || L("runtimeV3.cockpit.noMission");
  const missionStatusText = mission
    ? statusLabel(mission.status, L)
    : summary
      ? runtimeV3StatusLabel(L, summary.status)
      : "";
  const missionStatusColor = mission
    ? mission.status === "completed"
      ? "green"
      : mission.status === "failed"
        ? "red"
        : mission.status === "cancelled"
          ? "default"
          : ["budget_exhausted", "waiting_user", "paused"].includes(mission.status)
            ? "orange"
            : "blue"
    : runtimeV3StatusTone(summary?.status || "unknown");
  const refreshAll = () => {
    void runsQuery.refetch();
    void viewQuery.refetch();
    onRefresh?.();
  };

  return (
    <div className="runtime-v3-cockpit-workspace">
      <div className="runtime-v3-cockpit-layout">
        <section className="panel runtime-v3-cockpit-main">
          <div className="runtime-v3-cockpit-main-head">
            <div className="runtime-v3-cockpit-title">
              <p className="eyebrow">{L("runtimeV3.cockpit.conversationEyebrow")}</p>
              <h2>
                {summary?.objective
                  || conversationTitle
                  || L("runtimeV3.cockpit.conversationTitle")}
              </h2>
              <Text type="secondary">{L("runtimeV3.cockpit.conversationHint")}</Text>
            </div>
            <Space wrap className="runtime-v3-cockpit-actions">
              {runs.length > 1 ? (
                <Select
                  className="runtime-v3-cockpit-run-select"
                  value={selectedRunId || undefined}
                  placeholder={L("runtimeV3.cockpit.selectRun")}
                  onChange={(value) => setSelectedRunId(String(value))}
                  options={runs.slice(0, 30).map((run) => ({
                    value: run.run_id,
                    label: `${runtimeV3StatusLabel(L, run.status)} · ${runtimeV3TaskTypeLabel(L, run.task_type)} · ${run.objective.slice(0, 56)}`,
                  }))}
                />
              ) : null}
              <Button icon={<ReloadOutlined />} loading={runsQuery.isFetching || viewQuery.isFetching} onClick={refreshAll}>
                {L("common.refresh")}
              </Button>
              <Button icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>
                {L("runtimeV3.cockpit.openReports")}
              </Button>
            </Space>
          </div>

          {summary ? (
            <div className="runtime-v3-cockpit-meta">
              <Tag color={runtimeV3StatusTone(summary.status)}>{runtimeV3StatusLabel(L, summary.status)}</Tag>
              <Tag>{runtimeV3TaskTypeLabel(L, summary.task_type)}</Tag>
              <Tag>{runtimeV3EnvironmentKindLabel(L, summary.environment_kind || "")}</Tag>
              <Tag color={runtimeV3ReportStatusTone(summary.report_status)}>
                {runtimeV3ReportStatusLabel(L, summary.report_status)}
              </Tag>
              <Text code>{summary.run_id}</Text>
            </div>
          ) : null}

          <div className="runtime-v3-conversation-feed" aria-live="polite">
            {runsQuery.isLoading ? (
              <div className="runtime-v3-conversation-loading">
                <Skeleton active paragraph={{ rows: 7 }} />
              </div>
            ) : !selectedRunId ? (
              <div className="runtime-v3-conversation-empty">
                <ThunderboltOutlined className="runtime-v3-conversation-empty-icon" />
                <strong>{L("runtimeV3.cockpit.noRunTitle")}</strong>
                <Text type="secondary">{L("runtimeV3.cockpit.noRunHint")}</Text>
              </div>
            ) : (
              <>
                <ConversationMessage
                  role="operator"
                  label={L("runtimeV3.cockpit.taskObjective")}
                  icon={<FolderOpenOutlined />}
                >
                  <Paragraph>{summary?.objective || L("runtimeV3.tasks.noObjective")}</Paragraph>
                </ConversationMessage>

                {planningStream?.active ? (
                  <ConversationMessage
                    role="model"
                    label={L("runtimeV3.cockpit.conversationEyebrow")}
                    icon={<ClockCircleOutlined />}
                  >
                    <Text>{planningStream.text || L("runtimeV3.composer.catalogLoading")}</Text>
                  </ConversationMessage>
                ) : null}

                {viewQuery.isLoading ? (
                  <div className="runtime-v3-conversation-loading">
                    <Skeleton active paragraph={{ rows: 5 }} />
                  </div>
                ) : viewQuery.isError ? (
                  <Alert
                    type="warning"
                    showIcon
                    message={L("runtimeV3.run.unavailable")}
                    description={L("runtimeV3.run.unavailableHint")}
                  />
                ) : (
                  <>
                    <ConversationMessage
                      role="model"
                      label={L("runtimeV3.cockpit.latestProgress")}
                      meta={L("runtimeV3.cockpit.progressCount", { count: view?.observations.length || 0 })}
                      icon={<ThunderboltOutlined />}
                    >
                      {progress.length ? (
                        <div className="runtime-v3-progress-list">
                          {progress.map((item) => {
                            const tone = observationTone(item.status);
                            const observationSummary = runtimeV3ObservationSummary(
                              L,
                              item.kind,
                              item.trust_level,
                              item.summary,
                            );
                            return (
                              <div className="runtime-v3-progress-item" key={item.observation_id}>
                                <span className={`runtime-v3-progress-dot ${tone}`} aria-hidden />
                                <div className="runtime-v3-progress-copy">
                                  <div className="runtime-v3-progress-head">
                                    <Text strong>{runtimeV3ObservationKindLabel(L, item.kind) || L("runtimeV3.run.observationLabel", { id: item.observation_id })}</Text>
                                    <Tag color={tagColor(tone)}>
                                      {runtimeV3ObservationStatusLabel(L, item.status) || L("runtimeV3.run.notAvailable")}
                                    </Tag>
                                  </div>
                                  {observationSummary ? (
                                    <Paragraph ellipsis={{ rows: 2 }} title={observationSummary}>
                                      {observationSummary}
                                    </Paragraph>
                                  ) : null}
                                  <Text type="secondary">
                                    {item.target || L("runtimeV3.run.notAvailable")}
                                    {item.occurred_at ? ` · ${formatTimestamp(item.occurred_at)}` : ""}
                                  </Text>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      ) : (
                        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("runtimeV3.cockpit.noProgress")} />
                      )}
                    </ConversationMessage>

                    {view?.findings.length ? (
                      <ConversationMessage
                        role="judge"
                        label={L("runtimeV3.cockpit.latestFindings")}
                        meta={L("runtimeV3.run.tabCount", {
                          label: L("runtimeV3.run.tabFindings"),
                          count: view.findings.length,
                        })}
                        icon={<CheckCircleOutlined />}
                      >
                        <div className="runtime-v3-cockpit-findings">
                          {view.findings.slice(0, 3).map((finding) => (
                            <div className="runtime-v3-cockpit-finding" key={finding.finding_id}>
                              <div>
                                <Text strong>{finding.title || L("runtimeV3.run.findingFallback")}</Text>
                                <Text type="secondary" className="runtime-v3-record-id">{finding.finding_id}</Text>
                              </div>
                              <Tag color="green">{finding.evidence_ids.length} {L("runtimeV3.reports.metricEvidence")}</Tag>
                            </div>
                          ))}
                        </div>
                      </ConversationMessage>
                    ) : null}

                    {reportReady && view ? (
                      <ConversationMessage
                        role="model"
                        label={L("runtimeV3.cockpit.reportReady")}
                        meta={formatTimestamp(view.report.generated_at || "")}
                        icon={<FileTextOutlined />}
                      >
                        <Paragraph ellipsis={{ rows: 4 }}>
                          {reportExcerpt(view.report.markdown) || L("runtimeV3.cockpit.reportPreview")}
                        </Paragraph>
                        <Button type="link" icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>
                          {L("runtimeV3.cockpit.viewReport")}
                        </Button>
                      </ConversationMessage>
                    ) : null}
                  </>
                )}
              </>
            )}
          </div>

          {engagementId ? (
            <div className="runtime-v3-cockpit-composer">
              <RuntimeV3RunComposer
                engagementId={engagementId}
                variant="embedded"
                onCreated={(runId) => {
                  setSelectedRunId(runId);
                  void runsQuery.refetch();
                }}
              />
            </div>
          ) : null}
        </section>

        <aside className="runtime-v3-cockpit-side">
          {!modelConfigured ? (
            <Alert
              type="warning"
              showIcon
              message={L("runtimeV3.cockpit.modelMissing")}
              action={(
                <Button size="small" icon={<SettingOutlined />} onClick={() => onOpenWorkspace?.("settings")}>
                  {L("runtimeV3.cockpit.configureModel")}
                </Button>
              )}
            />
          ) : null}

          <section className="panel runtime-v3-rail-card">
            <p className="eyebrow">{L("runtimeV3.cockpit.missionEyebrow")}</p>
            <h3>{missionTitle}</h3>
            <Descriptions
              size="small"
              column={1}
              items={[
                {
                  key: "status",
                  label: L("runtimeV3.tasks.missionStatus"),
                  children: missionStatusText ? (
                    <Tag color={missionStatusColor}>
                      {missionStatusText}
                    </Tag>
                  ) : L("runtimeV3.run.notAvailable"),
                },
                {
                  key: "target",
                  label: L("runtimeV3.cockpit.missionTarget"),
                  children: missionTarget || L("runtimeV3.tasks.noTarget"),
                },
                {
                  key: "model",
                  label: L("runtimeV3.cockpit.metricModel"),
                  children: modelLabel || L("runtimeV3.run.notAvailable"),
                },
                {
                  key: "access",
                  label: L("runtimeV3.cockpit.metricAccess"),
                  children: accessLabel || L("runtimeV3.run.notAvailable"),
                },
              ]}
            />
            <Space wrap className="runtime-v3-rail-actions">
              <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("runtime")}>
                {L("runtimeV3.cockpit.openTaskCenter")}
              </Button>
              <Button icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>
                {L("runtimeV3.cockpit.openReports")}
              </Button>
            </Space>
          </section>

          <section className="panel runtime-v3-rail-card">
            <p className="eyebrow">{L("runtimeV3.cockpit.currentRun")}</p>
            <h3>{summary ? runtimeV3StatusLabel(L, summary.status) : L("runtimeV3.tasks.noProject")}</h3>
            {summary ? (
              <div className="runtime-v3-rail-metrics">
                <RailMetric label={L("runtimeV3.cockpit.metricTurns")} value={summary.turn_count} />
                <RailMetric label={L("runtimeV3.reports.metricEvidence")} value={summary.evidence_count} />
                <RailMetric label={L("runtimeV3.run.metricFindings")} value={view?.findings.length || 0} />
                <RailMetric label={L("runtimeV3.run.metricCache")} value={`${cacheRate}%`} />
              </div>
            ) : (
              <Text type="secondary">{L("runtimeV3.cockpit.currentRunEmpty")}</Text>
            )}
            {selectedRunId ? (
              <Button block type="primary" icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>
                {L("runtimeV3.cockpit.openRunDetails")}
              </Button>
            ) : null}
          </section>

          <section className="panel runtime-v3-rail-card">
            <p className="eyebrow">{L("runtimeV3.cockpit.recentRuns")}</p>
            {recentRuns.length ? (
              <div className="runtime-v3-recent-runs">
                {recentRuns.map((run) => (
                  <button
                    key={run.run_id}
                    type="button"
                    className={`runtime-v3-recent-run${run.run_id === selectedRunId ? " selected" : ""}`}
                    onClick={() => setSelectedRunId(run.run_id)}
                  >
                    <span className="runtime-v3-recent-run-head">
                      <Tag color={runtimeV3StatusTone(run.status)}>{runtimeV3StatusLabel(L, run.status)}</Tag>
                      <Text type="secondary">{runtimeV3TaskTypeLabel(L, run.task_type)}</Text>
                    </span>
                    <strong>{run.objective || run.run_id}</strong>
                    <Text type="secondary">
                      {L("runtimeV3.runs.turns", { count: run.turn_count })} · {L("runtimeV3.runs.evidenceCount", { count: run.evidence_count })}
                    </Text>
                  </button>
                ))}
              </div>
            ) : (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("runtimeV3.cockpit.recentRunsEmpty")} />
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}

function ConversationMessage({
  role,
  label,
  meta,
  icon,
  children,
}: {
  role: "operator" | "model" | "judge";
  label: string;
  meta?: string;
  icon: ReactNode;
  children: ReactNode;
}) {
  return (
    <article className={`runtime-v3-message ${role}`}>
      <span className="runtime-v3-message-avatar" aria-hidden>{icon}</span>
      <div className="runtime-v3-message-card">
        <div className="runtime-v3-message-head">
          <Text strong>{label}</Text>
          {meta ? <Text type="secondary">{meta}</Text> : null}
        </div>
        <div className="runtime-v3-message-body">{children}</div>
      </div>
    </article>
  );
}

function RailMetric({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="runtime-v3-rail-metric">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

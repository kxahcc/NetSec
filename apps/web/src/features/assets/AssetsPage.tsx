import { FileTextOutlined, ReloadOutlined, ThunderboltOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Progress, Select, Skeleton, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../../api";
import { WorkspaceOverview } from "../../components/product-workspace";
import {
  runtimeV3ObservationKindLabel,
  runtimeV3ObservationStatusLabel,
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { formatCount } from "../../product/number-format";
import { observedText } from "../../product/observed-value";
import { projectOptionLabel } from "../../product/project-presentation";
import { formatTimestamp } from "../../product/time-format";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  EngagementSummary,
  RuntimeV3Evidence,
  RuntimeV3Finding,
  RuntimeV3Observation,
  RuntimeV3RunSummary,
  RuntimeV3RunViewModel,
} from "../../types";

const { Paragraph, Text } = Typography;

type AssetsPageProps = {
  engagementId?: string;
  engagements?: EngagementSummary[];
  linkedRunId?: string;
  onSelectEngagement?: (engagementId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
};

type ObservedEndpoint = {
  target: string;
  origin: string;
  observations: number;
  evidence: number;
  findings: number;
  lastSeen: string;
  kinds: Array<[string, number]>;
  statuses: string[];
};

type EvidenceKindRow = {
  kind: string;
  count: number;
  percent: number;
};

function normalizedTarget(value: string | null | undefined): string {
  const raw = String(value || "").trim();
  if (!raw) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return raw;
  try {
    const parsed = new URL(raw);
    const path = `${parsed.pathname || "/"}${parsed.search}`;
    return `${parsed.origin}${path}`;
  } catch {
    return raw;
  }
}

function targetOrigin(target: string): string {
  try {
    return new URL(target).origin;
  } catch {
    return target;
  }
}

function newerTimestamp(left: string, right: string): string {
  if (!left) return right;
  if (!right) return left;
  return new Date(right).getTime() > new Date(left).getTime() ? right : left;
}

function countKinds(observations: RuntimeV3Observation[]): Array<[string, number]> {
  const counts = new Map<string, number>();
  for (const observation of observations) {
    const kind = String(observation.kind || "").trim();
    if (!kind) continue;
    counts.set(kind, (counts.get(kind) || 0) + 1);
  }
  return [...counts.entries()].sort((left, right) => right[1] - left[1]);
}

export function AssetsPage({
  engagementId = "",
  engagements = [],
  linkedRunId = "",
  onSelectEngagement,
  onOpenWorkspace,
}: AssetsPageProps) {
  const { L } = useI18n();
  const [selectedRunId, setSelectedRunId] = useState("");
  const runsQuery = useQuery({
    queryKey: ["runtime-v3-runs", engagementId || "all"],
    queryFn: () => api.runtimeV3Runs(100, engagementId) as Promise<RuntimeV3RunSummary[]>,
    enabled: Boolean(engagementId),
    refetchInterval: 4000,
  });
  const runs = useMemo(() => runsQuery.data || [], [runsQuery.data]);

  useEffect(() => {
    if (!runs.length) {
      setSelectedRunId("");
      return;
    }
    if (selectedRunId && runs.some((run) => run.run_id === selectedRunId)) return;
    const linked = linkedRunId ? runs.find((run) => run.run_id === linkedRunId) : undefined;
    const active = runs.find((run) => ["planned", "running", "paused"].includes(run.status));
    setSelectedRunId(linked?.run_id || active?.run_id || runs[0].run_id);
  }, [linkedRunId, runs, selectedRunId]);

  const selectedSummary = runs.find((run) => run.run_id === selectedRunId) || null;
  const viewQuery = useQuery({
    queryKey: ["runtime-v3-run-view", selectedRunId],
    queryFn: () => api.runtimeV3Run(selectedRunId) as Promise<RuntimeV3RunViewModel>,
    enabled: Boolean(selectedRunId),
    retry: false,
    refetchInterval: selectedSummary && ["planned", "running", "paused"].includes(selectedSummary.status)
      ? 2500
      : false,
    refetchIntervalInBackground: true,
  });
  const view = viewQuery.data || null;
  const summary = view?.summary || selectedSummary;

  const scopeTargets = useMemo(
    () => [...new Set([
      ...(summary?.scope_targets || []),
      ...(summary?.resource_scope_targets || []),
    ].map((target) => normalizedTarget(target)).filter(Boolean))],
    [summary?.resource_scope_targets, summary?.scope_targets],
  );

  const observedEndpoints = useMemo<ObservedEndpoint[]>(() => {
    if (!view) return [];
    const observationsByTarget = new Map<string, RuntimeV3Observation[]>();
    const evidenceByTarget = new Map<string, RuntimeV3Evidence[]>();
    const evidenceTargetById = new Map<string, string>();
    for (const observation of view.observations) {
      const target = normalizedTarget(observedText(observation.target));
      if (!target) continue;
      observationsByTarget.set(target, [...(observationsByTarget.get(target) || []), observation]);
    }
    for (const evidence of view.evidence) {
      const target = normalizedTarget(observedText(evidence.target));
      if (!target) continue;
      evidenceByTarget.set(target, [...(evidenceByTarget.get(target) || []), evidence]);
      evidenceTargetById.set(evidence.evidence_id, target);
    }
    const findingsByTarget = new Map<string, Set<string>>();
    for (const finding of view.findings) {
      const targets = new Set(
        finding.evidence_ids
          .map((evidenceId) => evidenceTargetById.get(evidenceId) || "")
          .filter(Boolean),
      );
      for (const target of targets) {
        const current = findingsByTarget.get(target) || new Set<string>();
        current.add(finding.finding_id);
        findingsByTarget.set(target, current);
      }
    }
    const keys = new Set([...observationsByTarget.keys(), ...evidenceByTarget.keys()]);
    return [...keys]
      .map((target) => {
        const observations = observationsByTarget.get(target) || [];
        const evidence = evidenceByTarget.get(target) || [];
        return {
          target,
          origin: targetOrigin(target),
          observations: observations.length,
          evidence: evidence.length,
          findings: findingsByTarget.get(target)?.size || 0,
          lastSeen: observations.reduce(
            (latest, item) => newerTimestamp(latest, item.occurred_at),
            "",
          ),
          kinds: countKinds(observations),
          statuses: [...new Set(observations.map((item) => item.status).filter(Boolean))],
        };
      })
      .sort((left, right) => (
        right.evidence - left.evidence
        || right.observations - left.observations
        || left.target.localeCompare(right.target)
      ));
  }, [view]);

  const evidenceKinds = useMemo<EvidenceKindRow[]>(() => {
    if (!view) return [];
    const counts = new Map<string, number>();
    for (const evidence of view.evidence) {
      const kind = String(evidence.kind || "unknown");
      counts.set(kind, (counts.get(kind) || 0) + 1);
    }
    const total = Math.max(1, view.evidence.length);
    return [...counts.entries()]
      .sort((left, right) => right[1] - left[1])
      .map(([kind, count]) => ({
        kind,
        count,
        percent: Math.max(1, Math.round((count / total) * 100)),
      }));
  }, [view]);

  const refresh = () => {
    void runsQuery.refetch();
    if (selectedRunId) void viewQuery.refetch();
  };

  return (
    <div className="span-12 runtime-v3-page-stack runtime-v3-assets-page">
      <WorkspaceOverview
        eyebrow={L("assets.workspace.eyebrow")}
        title={L("assets.workspace.title")}
        description={L("assets.workspace.description")}
        metrics={[
          { label: L("assets.workspace.metricScope"), value: formatCount(scopeTargets.length) },
          { label: L("assets.workspace.metricEndpoints"), value: formatCount(observedEndpoints.length) },
          { label: L("assets.workspace.metricEvidence"), value: formatCount(view?.evidence.length || 0) },
          { label: L("assets.workspace.metricFindings"), value: formatCount(view?.findings.length || 0) },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={runsQuery.isFetching} onClick={refresh}>
              {L("common.refresh")}
            </Button>
            <Button
              icon={<ThunderboltOutlined />}
              onClick={() => onOpenWorkspace?.("agent_chat")}
            >
              {L("assets.workspace.newTask")}
            </Button>
            <Button icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>
              {L("analytics.openReports")}
            </Button>
          </Space>
        )}
      >
        {engagements.length > 1 ? (
          <div className="runtime-v3-project-picker">
            <Text type="secondary">{L("analytics.project")}</Text>
            <Select
              value={engagementId || undefined}
              placeholder={L("analytics.projectPlaceholder")}
              onChange={(value) => onSelectEngagement?.(String(value))}
              options={engagements.map((engagement) => ({
                value: engagement.engagement_id,
                label: projectOptionLabel(engagement),
              }))}
            />
          </div>
        ) : null}
      </WorkspaceOverview>

      {!engagementId ? (
        <section className="panel span-12 runtime-v3-assets-empty">
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("assets.workspace.noProject")}</strong>
                <Text type="secondary">{L("assets.workspace.noProjectHint")}</Text>
              </span>
            )}
          />
        </section>
      ) : runsQuery.isLoading ? (
        <section className="panel span-12">
          <Skeleton active paragraph={{ rows: 8 }} />
        </section>
      ) : runsQuery.isError ? (
        <section className="panel span-12">
          <Alert
            type="error"
            showIcon
            message={L("assets.workspace.loadFailed")}
            description={(runsQuery.error as Error)?.message}
          />
        </section>
      ) : !runs.length ? (
        <section className="panel span-12 runtime-v3-assets-empty">
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("assets.workspace.noRuns")}</strong>
                <Text type="secondary">{L("assets.workspace.noRunsHint")}</Text>
              </span>
            )}
          />
          <Button type="primary" onClick={() => onOpenWorkspace?.("agent_chat")}>
            {L("assets.workspace.newTask")}
          </Button>
        </section>
      ) : (
        <>
          <section className="panel span-12 runtime-v3-assets-toolbar">
            <div className="runtime-v3-assets-toolbar-select">
              <div>
                <p className="eyebrow">{L("assets.workspace.runEyebrow")}</p>
                <Text strong>{L("assets.workspace.runTitle")}</Text>
              </div>
              <Select
                value={selectedRunId || undefined}
                onChange={(value) => setSelectedRunId(String(value))}
                options={runs.map((run) => ({
                  value: run.run_id,
                  label: `${runtimeV3TaskTypeLabel(L, run.task_type)} · ${runtimeV3StatusLabel(L, run.status)} · ${run.objective.slice(0, 52)}`,
                }))}
              />
            </div>
            {selectedSummary ? (
              <div className="runtime-v3-assets-run-tags">
                <Tag color={runtimeV3StatusTone(selectedSummary.status)}>
                  {runtimeV3StatusLabel(L, selectedSummary.status)}
                </Tag>
                <Tag>{runtimeV3TaskTypeLabel(L, selectedSummary.task_type)}</Tag>
                <Tag color={runtimeV3ReportStatusTone(selectedSummary.report_status)}>
                  {runtimeV3ReportStatusLabel(L, selectedSummary.report_status)}
                </Tag>
                <Text code>{selectedSummary.run_id}</Text>
              </div>
            ) : null}
          </section>

          <div className="runtime-v3-assets-layout">
            <section className="panel runtime-v3-assets-endpoints">
              <div className="runtime-v3-section-head-row">
                <div>
                  <p className="eyebrow">{L("assets.workspace.endpointsEyebrow")}</p>
                  <h2>{L("assets.workspace.endpointsTitle")}</h2>
                </div>
                <Text type="secondary">
                  {L("assets.workspace.endpointsHint", { count: observedEndpoints.length })}
                </Text>
              </div>
              {viewQuery.isLoading ? (
                <Skeleton active paragraph={{ rows: 8 }} />
              ) : viewQuery.isError || !view ? (
                <Alert
                  type="warning"
                  showIcon
                  message={L("assets.workspace.detailUnavailable")}
                  description={L("assets.workspace.detailUnavailableHint")}
                />
              ) : observedEndpoints.length ? (
                <div className="runtime-v3-endpoint-list">
                  {observedEndpoints.map((endpoint) => (
                    <article className="runtime-v3-endpoint-row" key={endpoint.target}>
                      <div className="runtime-v3-endpoint-main">
                        <div className="runtime-v3-endpoint-target">
                          <Text code className="runtime-v3-endpoint-url" title={endpoint.target}>
                            {endpoint.target}
                          </Text>
                          <Tag>{endpoint.origin}</Tag>
                        </div>
                        <Space wrap size={[6, 6]} className="runtime-v3-tag-row">
                          <Tag color="blue">{L("assets.workspace.countObservations", { count: endpoint.observations })}</Tag>
                          <Tag color="green">{L("runtimeV3.runs.evidenceCount", { count: endpoint.evidence })}</Tag>
                          {endpoint.findings ? (
                            <Tag color="gold">{L("runtimeV3.run.metricFindings")} {endpoint.findings}</Tag>
                          ) : null}
                          {endpoint.kinds.slice(0, 3).map(([kind, count]) => (
                            <Tag key={kind}>{runtimeV3ObservationKindLabel(L, kind)} · {count}</Tag>
                          ))}
                        </Space>
                      </div>
                      <div className="runtime-v3-endpoint-meta">
                        <Text type="secondary">
                          {endpoint.lastSeen ? formatTimestamp(endpoint.lastSeen) : L("runtimeV3.run.notAvailable")}
                        </Text>
                        <Space wrap size={[4, 4]}>
                          {endpoint.statuses.map((status) => (
                            <Tag key={status}>{runtimeV3ObservationStatusLabel(L, status)}</Tag>
                          ))}
                        </Space>
                      </div>
                    </article>
                  ))}
                </div>
              ) : (
                <div className="runtime-v3-assets-empty-inline">
                  <Empty
                    image={Empty.PRESENTED_IMAGE_SIMPLE}
                    description={L("assets.workspace.noEndpoints")}
                  />
                </div>
              )}
            </section>

            <aside className="runtime-v3-assets-side">
              <section className="panel runtime-v3-asset-side-card">
                <p className="eyebrow">{L("assets.workspace.scopeEyebrow")}</p>
                <h3>{L("assets.workspace.scopeTitle")}</h3>
                {scopeTargets.length ? (
                  <div className="runtime-v3-asset-scope-list">
                    {scopeTargets.map((target) => (
                      <Text code key={target}>{target}</Text>
                    ))}
                  </div>
                ) : (
                  <Text type="secondary">{L("assets.workspace.noScope")}</Text>
                )}
              </section>

              <section className="panel runtime-v3-asset-side-card">
                <p className="eyebrow">{L("assets.workspace.mixEyebrow")}</p>
                <h3>{L("assets.workspace.evidenceMixTitle")}</h3>
                {evidenceKinds.length ? (
                  <div className="runtime-v3-asset-mix-list">
                    {evidenceKinds.map((item) => (
                      <div className="runtime-v3-asset-mix-row" key={item.kind}>
                        <div>
                          <Text>{runtimeV3ObservationKindLabel(L, item.kind)}</Text>
                          <Text type="secondary">{formatCount(item.count)}</Text>
                        </div>
                        <Progress percent={item.percent} showInfo={false} size="small" />
                      </div>
                    ))}
                  </div>
                ) : (
                  <Text type="secondary">{L("assets.workspace.noEvidence")}</Text>
                )}
              </section>

              <section className="panel runtime-v3-asset-side-card">
                <p className="eyebrow">{L("assets.workspace.findingsEyebrow")}</p>
                <h3>{L("assets.workspace.findingsTitle")}</h3>
                {view?.findings.length ? (
                  <div className="runtime-v3-asset-findings">
                    {view.findings.map((finding) => (
                      <article key={finding.finding_id}>
                        <Text strong>{finding.title || L("runtimeV3.run.findingFallback")}</Text>
                        {finding.summary ? <Paragraph ellipsis={{ rows: 2 }}>{finding.summary}</Paragraph> : null}
                        <Text type="secondary">
                          {L("runtimeV3.runs.evidenceCount", { count: finding.evidence_ids.length })}
                        </Text>
                      </article>
                    ))}
                  </div>
                ) : (
                  <Text type="secondary">{L("assets.workspace.noFindings")}</Text>
                )}
              </section>
            </aside>
          </div>
        </>
      )}
    </div>
  );
}

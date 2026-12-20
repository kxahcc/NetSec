import { FileTextOutlined, ReloadOutlined, ThunderboltOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Input, Select, Skeleton, Space, Table, Tabs, Tag, Typography } from "antd";
import type { ColumnsType } from "antd/es/table";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { WorkspaceOverview } from "../../components/product-workspace";
import { useI18n, type Localizer } from "../../i18n";
import { rememberSelectedRun } from "../../product/handoff";
import { formatCount } from "../../product/number-format";
import { observedText } from "../../product/observed-value";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { usePaging } from "../../product/table-paging";
import { formatTimestamp } from "../../product/time-format";
import { useProductProjects } from "../../product/use-product-projects";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  ProductAsset,
  ProductCoverageRecord,
  ProductFinding,
} from "../../types/product-v3";

const { Paragraph, Text } = Typography;

type AssetsPageProps = {
  currentProjectId?: string;
  onSelectProject?: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
};

const COVERAGE_STATES = ["observed", "observed_negative", "unknown", "blocked", "unavailable"] as const;
type CoverageState = (typeof COVERAGE_STATES)[number];

function coverageStateLabel(L: Localizer, state: string): string {
  const key = `r4.assets.state.${state}`;
  const label = L(key);
  return label === key ? state || L("r4.common.notAvailable") : label;
}

function coverageStateColor(state: string): string {
  if (state === "observed") return "green";
  if (state === "observed_negative") return "blue";
  if (state === "unknown") return "gold";
  if (state === "blocked") return "red";
  if (state === "unavailable") return "default";
  return "default";
}

function formatConfidence(L: Localizer, value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) {
    return L("r4.common.notAvailable");
  }
  return `${Math.round(Math.max(0, Math.min(1, Number(value))) * 100)}%`;
}

function displayTime(L: Localizer, value: string | null | undefined): string {
  return value ? formatTimestamp(value) : L("r4.common.notAvailable");
}

function prettyJson(value: Record<string, unknown> | null | undefined): string {
  if (!value || !Object.keys(value).length) return "{}";
  try {
    return JSON.stringify(value, null, 2).slice(0, 4000);
  } catch {
    return String(value);
  }
}

export function AssetsPage({
  currentProjectId = "",
  onSelectProject,
  onOpenWorkspace,
}: AssetsPageProps) {
  const { L } = useI18n();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const projectId = currentProjectId;
  const selectedProject = projects.find((project) => project.project_id === projectId) || null;
  const [activeTab, setActiveTab] = useState("assets");
  const [assetQuery, setAssetQuery] = useState("");
  const [assetType, setAssetType] = useState("all");
  const [coverageQuery, setCoverageQuery] = useState("");
  const [coverageState, setCoverageState] = useState("all");
  const assetPaging = usePaging(10, (total) => L("r4.common.total", { total }));
  const coveragePaging = usePaging(10, (total) => L("r4.common.total", { total }));

  const readModelQuery = useQuery({
    queryKey: productQueryKeys.readModel(projectId),
    queryFn: () => productApi.getProjectReadModel(projectId),
    enabled: Boolean(projectId),
    refetchInterval: 8000,
  });
  const readModel = readModelQuery.data;
  const authorizedTargets = selectedProject?.config_snapshot.scope_snapshot.allowed_roots || [];

  const assetTypes = useMemo(
    () => [...new Set((readModel?.assets || []).map((item) => item.asset_type).filter(Boolean))].sort(),
    [readModel?.assets],
  );
  const filteredAssets = useMemo(() => {
    const query = assetQuery.trim().toLowerCase();
    return (readModel?.assets || []).filter((asset) => {
      if (assetType !== "all" && asset.asset_type !== assetType) return false;
      if (!query) return true;
      const haystack = [
        asset.value,
        asset.asset_type,
        ...asset.capabilities,
        ...asset.run_ids,
        JSON.stringify(asset.attributes || {}),
      ].join(" ").toLowerCase();
      return haystack.includes(query);
    });
  }, [assetQuery, assetType, readModel?.assets]);

  const filteredCoverage = useMemo(() => {
    const query = coverageQuery.trim().toLowerCase();
    return (readModel?.coverage || []).filter((item) => {
      if (coverageState !== "all" && item.state !== coverageState) return false;
      if (!query) return true;
      return [item.surface, item.subject, item.state, item.summary]
        .join(" ")
        .toLowerCase()
        .includes(query);
    });
  }, [coverageQuery, coverageState, readModel?.coverage]);

  const surfaceSummary = useMemo(() => {
    const bySurface = new Map<string, Record<CoverageState, number>>();
    for (const item of readModel?.coverage || []) {
      const row = bySurface.get(item.surface) || {
        observed: 0,
        observed_negative: 0,
        unknown: 0,
        blocked: 0,
        unavailable: 0,
      };
      if ((COVERAGE_STATES as readonly string[]).includes(item.state)) {
        row[item.state as CoverageState] += 1;
      }
      bySurface.set(item.surface, row);
    }
    return [...bySurface.entries()].sort(([left], [right]) => left.localeCompare(right));
  }, [readModel?.coverage]);

  useEffect(() => {
    assetPaging.clampTo(filteredAssets.length);
  }, [assetPaging.clampTo, filteredAssets.length]);
  useEffect(() => {
    coveragePaging.clampTo(filteredCoverage.length);
  }, [coveragePaging.clampTo, filteredCoverage.length]);

  const openSourceRun = (runId: string) => {
    if (!runId) return;
    rememberSelectedRun(runId);
    onOpenWorkspace?.("project_tasks");
  };
  const refresh = () => {
    void projectsQuery.refetch();
    void readModelQuery.refetch();
  };

  const assetColumns: ColumnsType<ProductAsset> = [
    {
      title: L("r4.assets.columnAsset"),
      key: "asset",
      render: (_, item) => (
        <div className="r4-asset-cell">
          <Text strong className="r4-breakable">{observedText(item.value) || L("r4.common.notAvailable")}</Text>
          <Tag>{item.asset_type || L("r4.common.notAvailable")}</Tag>
        </div>
      ),
    },
    {
      title: L("r4.assets.columnConfidence"),
      key: "confidence",
      width: 96,
      render: (_, item) => formatConfidence(L, item.confidence),
    },
    {
      title: L("r4.assets.columnSeen"),
      key: "seen",
      width: 210,
      render: (_, item) => (
        <div className="r4-stacked-meta">
          <Text type="secondary">{L("r4.assets.firstSeen", { time: displayTime(L, item.first_seen_at) })}</Text>
          <Text type="secondary">{L("r4.assets.lastSeen", { time: displayTime(L, item.last_seen_at) })}</Text>
        </div>
      ),
    },
    {
      title: L("r4.assets.columnProvenance"),
      key: "provenance",
      width: 260,
      render: (_, item) => (
        <Space wrap size={[4, 4]}>
          <Tag color="blue">{L("r4.assets.runCount", { count: item.run_ids.length })}</Tag>
          <Tag color="green">{L("r4.assets.evidenceCount", { count: item.evidence_ids.length })}</Tag>
          {item.capabilities.slice(0, 3).map((capability) => (
            <Tag key={capability}>{capability}</Tag>
          ))}
          {item.capabilities.length > 3 ? <Tag>+{item.capabilities.length - 3}</Tag> : null}
        </Space>
      ),
    },
  ];

  const coverageColumns: ColumnsType<ProductCoverageRecord> = [
    {
      title: L("r4.assets.columnSurface"),
      dataIndex: "surface",
      width: 150,
      render: (surface: string) => <Tag color="blue">{surface || L("r4.common.notAvailable")}</Tag>,
    },
    {
      title: L("r4.assets.columnSubject"),
      dataIndex: "subject",
      width: 220,
      render: (subject: string) => <Text code className="r4-breakable">{observedText(subject) || L("r4.common.notAvailable")}</Text>,
    },
    {
      title: L("r4.assets.columnState"),
      dataIndex: "state",
      width: 130,
      render: (state: string) => (
        <Tag color={coverageStateColor(state)}>{coverageStateLabel(L, state)}</Tag>
      ),
    },
    {
      title: L("r4.assets.columnObservations"),
      dataIndex: "observation_count",
      width: 82,
      render: (value: number) => formatCount(value),
    },
    {
      title: L("r4.assets.columnCoverageEvidence"),
      key: "evidence",
      width: 82,
      render: (_, item) => formatCount(item.evidence_ids.length),
    },
    {
      title: L("r4.assets.columnLastObserved"),
      dataIndex: "last_observed_at",
      width: 160,
      render: (value: string) => value ? formatTimestamp(value) : L("r4.common.notAvailable"),
    },
    {
      title: L("r4.assets.columnSummary"),
      dataIndex: "summary",
      render: (value: string) => (
        <Paragraph ellipsis={{ rows: 2 }} className="r4-table-summary">
          {value || L("r4.common.notAvailable")}
        </Paragraph>
      ),
    },
  ];

  const findings = readModel?.findings || [];

  return (
    <div className="span-12 runtime-v3-page-stack runtime-v3-assets-page r4-page">
      <WorkspaceOverview
        eyebrow={L("assets.workspace.eyebrow")}
        title={L("assets.workspace.title")}
        description={L("r4.assets.description")}
        metrics={[
          { label: L("r4.assets.metricTargets"), value: formatCount(authorizedTargets.length) },
          { label: L("r4.assets.metricAssets"), value: readModel ? formatCount(readModel.assets.length) : "—" },
          { label: L("r4.assets.metricCoverage"), value: readModel ? formatCount(readModel.coverage.length) : "—" },
          { label: L("r4.assets.metricFindings"), value: readModel ? formatCount(findings.length) : "—" },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={readModelQuery.isFetching} onClick={refresh}>
              {L("r4.common.refresh")}
            </Button>
            <Button icon={<ThunderboltOutlined />} onClick={() => onOpenWorkspace?.("agent_chat")}>
              {L("assets.workspace.newTask")}
            </Button>
            <Button icon={<FileTextOutlined />} onClick={() => onOpenWorkspace?.("reports")}>
              {L("r4.common.openReports")}
            </Button>
          </Space>
        )}
      >
        {projects.length > 1 ? (
          <div className="runtime-v3-project-picker">
            <Text type="secondary">{L("r4.common.currentProject")}</Text>
            <Select
              value={projectId || undefined}
              placeholder={L("r4.common.selectProject")}
              onChange={(value) => onSelectProject?.(String(value))}
              options={projects.map((project) => ({
                value: project.project_id,
                label: `${project.title || project.project_id} · ${project.config_snapshot.scope_snapshot.allowed_roots[0] || project.project_id}`,
              }))}
            />
          </div>
        ) : null}
      </WorkspaceOverview>

      {!projectId ? (
        <section className="panel span-12 runtime-v3-assets-empty">
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("r4.assets.noProject")}</strong>
                <Text type="secondary">{L("r4.assets.noProjectHint")}</Text>
              </span>
            )}
          />
        </section>
      ) : readModelQuery.isLoading ? (
        <section className="panel span-12">
          <Skeleton active paragraph={{ rows: 8 }} />
        </section>
      ) : readModelQuery.isError ? (
        <section className="panel span-12">
          <Alert
            type="error"
            showIcon
            message={L("r4.assets.loadFailed")}
            description={(readModelQuery.error as Error)?.message}
            action={<Button size="small" onClick={() => void readModelQuery.refetch()}>{L("r4.common.retry")}</Button>}
          />
        </section>
      ) : !readModel || readModel.run_count === 0 ? (
        <section className="panel span-12 runtime-v3-assets-empty">
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={(
              <span>
                <strong>{L("r4.assets.noRuns")}</strong>
                <Text type="secondary">{L("r4.assets.noRunsHint")}</Text>
              </span>
            )}
          />
          <Button type="primary" onClick={() => onOpenWorkspace?.("agent_chat")}>
            {L("assets.workspace.newTask")}
          </Button>
        </section>
      ) : (
        <>
          <section className="panel span-12 r4-assets-status-strip">
            <Space wrap size={[8, 8]}>
              <Tag color={readModel.unclassified_observation_count ? "gold" : "default"}>
                {L("r4.assets.unclassified", { count: readModel.unclassified_observation_count })}
              </Tag>
              <Text code>{L("r4.assets.projectionHash", { hash: readModel.projection_sha256.slice(0, 16) })}</Text>
            </Space>
          </section>

          <section className="panel span-12 r4-assets-workspace">
            <Tabs
              activeKey={activeTab}
              onChange={setActiveTab}
              destroyOnHidden={false}
              items={[
                {
                  key: "assets",
                  label: `${L("r4.assets.tabAssets")} · ${formatCount(readModel.assets.length)}`,
                  children: (
                    <div className="r4-tab-body">
                      <div className="r4-toolbar">
                        <Input.Search
                          allowClear
                          value={assetQuery}
                          onChange={(event) => setAssetQuery(event.target.value)}
                          onSearch={() => assetPaging.reset()}
                          placeholder={L("r4.assets.searchAssets")}
                          aria-label={L("r4.assets.searchAssets")}
                        />
                        <Select
                          value={assetType}
                          onChange={(value) => {
                            setAssetType(String(value));
                            assetPaging.reset();
                          }}
                          aria-label={L("r4.assets.filterAssetType")}
                          options={[
                            { value: "all", label: L("r4.assets.allAssetTypes") },
                            ...assetTypes.map((value) => ({ value, label: value })),
                          ]}
                        />
                      </div>
                      <Text type="secondary" className="r4-section-note">{L("r4.assets.assetsHint")}</Text>
                      {filteredAssets.length ? (
                        <Table<ProductAsset>
                          rowKey="asset_key"
                          size="small"
                          columns={assetColumns}
                          dataSource={filteredAssets}
                          pagination={assetPaging.pagination}
                          scroll={{ x: 900 }}
                          expandable={{
                            rowExpandable: (item) => Object.keys(item.attributes || {}).length > 0,
                            expandedRowRender: (item) => (
                              <div>
                                <Text type="secondary">{L("r4.assets.attributesTitle")}</Text>
                                <pre className="r4-json-block">{prettyJson(item.attributes)}</pre>
                              </div>
                            ),
                          }}
                        />
                      ) : (
                        <Empty
                          image={Empty.PRESENTED_IMAGE_SIMPLE}
                          description={(
                            <span>
                              <strong>{readModel.assets.length ? L("r4.assets.noAssetMatches") : L("r4.assets.noAssets")}</strong>
                              <Text type="secondary">{readModel.assets.length ? "" : L("r4.assets.noAssetsHint")}</Text>
                            </span>
                          )}
                        />
                      )}
                    </div>
                  ),
                },
                {
                  key: "coverage",
                  label: `${L("r4.assets.tabCoverage")} · ${formatCount(readModel.coverage.length)}`,
                  children: (
                    <div className="r4-tab-body">
                      <Text type="secondary" className="r4-section-note">{L("r4.assets.coverageHint")}</Text>
                      {surfaceSummary.length ? (
                        <section className="r4-coverage-matrix" aria-label={L("r4.assets.coverageMatrix")}>
                          <Text strong>{L("r4.assets.coverageMatrix")}</Text>
                          <div className="r4-coverage-matrix-grid">
                            {surfaceSummary.map(([surface, counts]) => (
                              <article className="r4-coverage-matrix-card" key={surface}>
                                <Text strong>{surface}</Text>
                                <Space wrap size={[4, 4]}>
                                  {COVERAGE_STATES.filter((state) => counts[state] > 0).map((state) => (
                                    <Tag key={state} color={coverageStateColor(state)}>
                                      {coverageStateLabel(L, state)} · {counts[state]}
                                    </Tag>
                                  ))}
                                </Space>
                              </article>
                            ))}
                          </div>
                        </section>
                      ) : null}
                      <div className="r4-toolbar">
                        <Input.Search
                          allowClear
                          value={coverageQuery}
                          onChange={(event) => setCoverageQuery(event.target.value)}
                          onSearch={() => coveragePaging.reset()}
                          placeholder={L("r4.assets.searchCoverage")}
                          aria-label={L("r4.assets.searchCoverage")}
                        />
                        <Select
                          value={coverageState}
                          onChange={(value) => {
                            setCoverageState(String(value));
                            coveragePaging.reset();
                          }}
                          aria-label={L("r4.assets.filterCoverageState")}
                          options={[
                            { value: "all", label: L("r4.assets.allCoverageStates") },
                            ...COVERAGE_STATES.map((state) => ({
                              value: state,
                              label: coverageStateLabel(L, state),
                            })),
                          ]}
                        />
                      </div>
                      {filteredCoverage.length ? (
                        <Table<ProductCoverageRecord>
                          rowKey="coverage_key"
                          size="small"
                          columns={coverageColumns}
                          dataSource={filteredCoverage}
                          pagination={coveragePaging.pagination}
                          scroll={{ x: 920 }}
                        />
                      ) : (
                        <Empty
                          image={Empty.PRESENTED_IMAGE_SIMPLE}
                          description={(
                            <span>
                              <strong>{readModel.coverage.length ? L("r4.assets.noCoverageMatches") : L("r4.assets.noCoverage")}</strong>
                              <Text type="secondary">{readModel.coverage.length ? "" : L("r4.assets.noCoverageHint")}</Text>
                            </span>
                          )}
                        />
                      )}
                    </div>
                  ),
                },
                {
                  key: "findings",
                  label: `${L("r4.assets.tabFindings")} · ${formatCount(findings.length)}`,
                  children: (
                    <div className="r4-tab-body">
                      <Text type="secondary" className="r4-section-note">{L("r4.assets.findingsHint")}</Text>
                      {findings.length ? (
                        <div className="r4-finding-list">
                          {findings.map((finding: ProductFinding) => (
                            <article className="r4-finding-card" key={finding.record_id}>
                              <div className="r4-finding-card-head">
                                <div>
                                  <Text strong>{finding.title || L("runtimeV3.run.findingFallback")}</Text>
                                  <Text code>{finding.finding_id}</Text>
                                </div>
                                <Button size="small" onClick={() => openSourceRun(finding.run_id)}>
                                  {L("r4.assets.openSourceRun")}
                                </Button>
                              </div>
                              {finding.summary ? <Paragraph>{finding.summary}</Paragraph> : null}
                              <Space wrap size={[6, 6]}>
                                <Tag>{finding.run_id}</Tag>
                                <Tag color="green">{L("r4.assets.evidenceCount", { count: finding.evidence_ids.length })}</Tag>
                                <Tag color="blue">{L("r4.reports.verdict")} · {finding.verdict_ids.length}</Tag>
                                <Text type="secondary">{displayTime(L, finding.created_at)}</Text>
                              </Space>
                            </article>
                          ))}
                        </div>
                      ) : (
                        <Empty
                          image={Empty.PRESENTED_IMAGE_SIMPLE}
                          description={(
                            <span>
                              <strong>{L("r4.assets.noFindings")}</strong>
                              <Text type="secondary">{L("r4.assets.noFindingsHint")}</Text>
                            </span>
                          )}
                        />
                      )}
                    </div>
                  ),
                },
              ]}
            />
          </section>
        </>
      )}
    </div>
  );
}

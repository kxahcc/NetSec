import { ApartmentOutlined, FolderOpenOutlined, ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Descriptions, Drawer, Empty, Select, Space, Table, Tabs, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { AssessmentAdmissionBanner } from "../../components/assessment-admission-banner";
import { AssetsSurfaceSummary } from "../../components/assets-surface-summary";
import { ProductCoverageMatrix } from "../../components/product-coverage-matrix";
import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { ProductRelationPanel, RelationProvenance } from "../../components/product-relation-panel";
import { ProductResultPanel } from "../../components/product-result-panel";
import { ProductLoadingPanel, ProductMessagePanel } from "../../components/product-state-panel";
import { WorkspaceOverview } from "../../components/product-workspace";
import {
  runtimeV3AssetTypeLabel,
  runtimeV3CapabilityLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { rememberSelectedRun } from "../../product/handoff";
import { formatCount, formatPercent } from "../../product/number-format";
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
  ProjectRelationRecord,
} from "../../types/product-v3";

const { Text, Paragraph } = Typography;

const ASSET_TYPE_TONES: Record<string, string> = {
  domain: "cyan",
  ip: "purple",
  cidr: "geekblue",
  network_address: "geekblue",
  service: "green",
  url: "blue",
  api_endpoint: "magenta",
  api_channel: "magenta",
  certificate: "gold",
  email: "orange",
  cve: "red",
  hash: "default",
};

export function AssetsPage({
  currentProjectId = "",
  onSelectProject,
  onOpenWorkspace,
}: {
  currentProjectId?: string;
  onSelectProject?: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const project = projects.find((item) => item.project_id === currentProjectId) || null;
  const projectId = project?.project_id || "";
  const [assetType, setAssetType] = useState("");
  const [runId, setRunId] = useState("");
  const [capability, setCapability] = useState("");
  const [evidenceFilter, setEvidenceFilter] = useState<"all" | "with" | "without">("all");
  const [coverageState, setCoverageState] = useState("");
  const [selectedAsset, setSelectedAsset] = useState<ProductAsset | null>(null);
  const [selectedRelation, setSelectedRelation] = useState<ProjectRelationRecord | null>(null);
  const assetPaging = usePaging(20, undefined, { showSizeChanger: false });
  const coveragePaging = usePaging(20, undefined, { showSizeChanger: false });
  const findingsPaging = usePaging(20, undefined, { showSizeChanger: false });
  const { clampTo: clampAssetPaging } = assetPaging;
  const { clampTo: clampCoveragePaging } = coveragePaging;
  const { clampTo: clampFindingsPaging } = findingsPaging;

  const overviewQuery = useQuery({
    queryKey: productQueryKeys.overview(projectId),
    queryFn: () => productApi.getProjectOverview(projectId),
    enabled: Boolean(projectId),
    refetchInterval: 8000,
  });
  const readModelQuery = useQuery({
    queryKey: productQueryKeys.readModel(projectId),
    queryFn: () => productApi.getProjectReadModel(projectId),
    enabled: Boolean(projectId),
    refetchInterval: 8000,
  });
  const relationsQuery = useQuery({
    queryKey: productQueryKeys.projectRelations(projectId),
    queryFn: () => productApi.getProjectRelations(projectId, { limit: 500 }),
    enabled: Boolean(projectId),
    refetchInterval: 8000,
  });

  const overview = overviewQuery.data || null;
  const readModel = readModelQuery.data || null;
  const relationProjection = relationsQuery.data || null;
  const attackPerspective = overview?.perspectives.find((item) => item.perspective_id === "attack_surface") || null;
  const assets = readModel?.assets || [];
  const coverage = readModel?.coverage || [];
  const findings = readModel?.findings || [];
  const relations = relationProjection?.relations || [];
  const assetTypes = useMemo(() => [...new Set(assets.map((item) => item.asset_type))].sort(), [assets]);
  const assetRuns = useMemo(
    () => [...new Set(assets.flatMap((item) => item.run_ids))].sort(),
    [assets],
  );
  const runLabels = useMemo(
    () => new Map(
      (readModel?.runs || []).map((run) => [run.run_id, run.title || run.objective || run.run_id]),
    ),
    [readModel?.runs],
  );
  const capabilities = useMemo(
    () => [...new Set(assets.flatMap((item) => item.capabilities))].sort(),
    [assets],
  );
  const filteredAssets = useMemo(
    () => assets.filter((item) => (
      (!assetType || item.asset_type === assetType)
      && (!runId || item.run_ids.includes(runId))
      && (!capability || item.capabilities.includes(capability))
      && (evidenceFilter === "all"
        || (evidenceFilter === "with" ? item.evidence_ids.length > 0 : item.evidence_ids.length === 0))
    )),
    [assetType, assets, capability, evidenceFilter, runId],
  );
  const filteredCoverage = useMemo(
    () => coverage.filter((item) => !coverageState || item.state === coverageState),
    [coverage, coverageState],
  );
  const roots = project?.config_snapshot.scope_snapshot.allowed_roots || [];
  const unclassifiedCount = readModel?.unclassified_observation_count || 0;
  const hasAnyData = assets.length + coverage.length + findings.length + relations.length + unclassifiedCount > 0;

  useEffect(() => {
    clampAssetPaging(filteredAssets.length);
    clampCoveragePaging(filteredCoverage.length);
    clampFindingsPaging(findings.length);
  }, [
    clampAssetPaging,
    clampCoveragePaging,
    clampFindingsPaging,
    filteredAssets.length,
    filteredCoverage.length,
    findings.length,
  ]);

  if (!projectId) {
    return (
      <div className="span-12 r3-page">
        <WorkspaceOverview
          eyebrow={L("r4.assets.eyebrow")}
          title={L("r4.assets.title")}
          description={L("r4.assets.description")}
          metrics={[{ label: L("r3.context.currentProject"), value: L("r3.common.notAvailable") }]}
        />
        <ProductProjectContextBar
          projects={projects}
          currentProjectId={currentProjectId}
          onSelectProject={(value) => onSelectProject?.(value)}
          onOpenProjects={() => onOpenWorkspace?.("projects")}
        />
        <ProductMessagePanel
          tone="info"
          title={L("r4.assets.noProjectTitle")}
          description={L("r4.assets.noProjectHint")}
          action={<Button onClick={() => onOpenWorkspace?.("projects")}>{L("r3.common.openProjects")}</Button>}
        />
      </div>
    );
  }

  return (
    <div className="span-12 r3-page r4-assets-page">
      <WorkspaceOverview
        eyebrow={L("r4.assets.eyebrow")}
        title={L("r4.assets.title")}
        description={L("r4.assets.description")}
        metrics={[
          { label: L("r4.assets.metricAssets"), value: formatCount(assets.length), hint: `${formatCount(roots.length)} ${L("r3.context.scopeRoots")}` },
          { label: L("r4.assets.metricCoverage"), value: formatCount(coverage.length) },
          { label: L("r4.assets.metricFindings"), value: formatCount(findings.length) },
          { label: L("r4.assets.metricRelations"), value: formatCount(relationProjection?.total || 0) },
          { label: L("r4.assets.metricUnclassified"), value: formatCount(readModel?.unclassified_observation_count || 0) },
        ]}
        actions={(
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={overviewQuery.isFetching || readModelQuery.isFetching || relationsQuery.isFetching} onClick={() => { void overviewQuery.refetch(); void readModelQuery.refetch(); void relationsQuery.refetch(); }}>
              {L("r3.common.refresh")}
            </Button>
            <Button icon={<FolderOpenOutlined />} onClick={() => onOpenWorkspace?.("project_tasks")}>{L("r4.assets.openRuns")}</Button>
          </Space>
        )}
      />

      <ProductProjectContextBar
        projects={projects}
        currentProjectId={projectId}
        onSelectProject={(value) => onSelectProject?.(value)}
        onOpenProjects={() => onOpenWorkspace?.("projects")}
        loading={projectsQuery.isFetching}
      />
      <AssessmentAdmissionBanner projectId={projectId} />

      {overviewQuery.isLoading || readModelQuery.isLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {overviewQuery.isError || readModelQuery.isError ? (
        <Alert
          type="warning"
          showIcon
          message={L("r3.state.failedTitle")}
          description={userFacingErrorMessage(overviewQuery.error || readModelQuery.error, L)}
          action={<Button size="small" onClick={() => { void overviewQuery.refetch(); void readModelQuery.refetch(); }}>{L("r3.common.retry")}</Button>}
        />
      ) : null}
      {relationsQuery.isError ? (
        <Alert
          type="warning"
          showIcon
          message={L("r4.assets.relationsUnavailable")}
          description={userFacingErrorMessage(relationsQuery.error, L)}
          action={<Button size="small" onClick={() => void relationsQuery.refetch()}>{L("r3.common.retry")}</Button>}
        />
      ) : null}
      {attackPerspective?.status === "blocked" ? (
        <Alert type="warning" showIcon message={L(attackPerspective.reason_key || "assessment.perspective.reason.missingCapability")} />
      ) : null}

      {!hasAnyData && !overviewQuery.isLoading && !readModelQuery.isLoading && !relationsQuery.isLoading && !relationsQuery.isError ? (
        <section className="panel span-12 r4-surface-empty">
          <span className="r4-empty-icon"><ApartmentOutlined /></span>
          <strong>{L("r4.assets.emptyTitle")}</strong>
          <Paragraph type="secondary">{L("r4.assets.emptyHint")}</Paragraph>
          <Space wrap>
            <Button type="primary" onClick={() => onOpenWorkspace?.("projects")}>{L("r3.common.openProjects")}</Button>
            <Button onClick={() => onOpenWorkspace?.("project_tasks")}>{L("r4.assets.openRuns")}</Button>
          </Space>
        </section>
      ) : (
        <section className="panel span-12 r4-surface-panel">
          <AssetsSurfaceSummary
            assets={assets}
            dimensions={attackPerspective?.dimensions || []}
            findingCount={findings.length}
            relationCount={relationProjection?.total || 0}
            unclassifiedCount={readModel?.unclassified_observation_count || 0}
          />
          <Tabs
            destroyOnHidden
            items={[
              {
                key: "assets",
                label: `${L("r4.assets.tabAssets")} · ${formatCount(assets.length)}`,
                children: (
                  <>
                    <div className="r4-surface-toolbar">
                      <Select
                        allowClear
                        value={assetType || undefined}
                        placeholder={L("r4.assets.filterType")}
                        options={assetTypes.map((value) => ({ value, label: runtimeV3AssetTypeLabel(L, value) }))}
                        onChange={(value) => { setAssetType(value || ""); assetPaging.reset(); }}
                      />
                      <Select
                        allowClear
                        value={runId || undefined}
                        placeholder={L("r4.assets.filterRun")}
                        showSearch
                        optionFilterProp="label"
                        options={assetRuns.map((value) => ({ value, label: runLabels.get(value) || value }))}
                        onChange={(value) => { setRunId(value || ""); assetPaging.reset(); }}
                      />
                      <Select
                        allowClear
                        value={capability || undefined}
                        placeholder={L("r4.assets.filterCapability")}
                        options={capabilities.map((value) => ({
                          value,
                          label: runtimeV3CapabilityLabel(L, value),
                        }))}
                        onChange={(value) => { setCapability(value || ""); assetPaging.reset(); }}
                      />
                      <Select
                        value={evidenceFilter}
                        placeholder={L("r4.assets.filterEvidence")}
                        options={[
                          { value: "all", label: L("r4.assets.evidenceAll") },
                          { value: "with", label: L("r4.assets.evidenceWith") },
                          { value: "without", label: L("r4.assets.evidenceWithout") },
                        ]}
                        onChange={(value) => {
                          setEvidenceFilter(value as "all" | "with" | "without");
                          assetPaging.reset();
                        }}
                      />
                    </div>
                    <Text type="secondary" className="r4-surface-hint">
                      {L("r4.assets.assetCatalogHint")}
                    </Text>
                    {filteredAssets.length ? (
                      <Table<ProductAsset>
                        rowKey="asset_key"
                        size="middle"
                        dataSource={filteredAssets}
                        pagination={assetPaging.pagination}
                        scroll={{ x: 1080 }}
                        columns={[
                          {
                            title: L("r4.assets.columnType"),
                            dataIndex: "asset_type",
                            width: 130,
                            render: (value: string) => (
                              <Tag color={ASSET_TYPE_TONES[value] || "blue"}>{runtimeV3AssetTypeLabel(L, value)}</Tag>
                            ),
                          },
                          {
                            title: L("r4.assets.columnValue"),
                            dataIndex: "value",
                            render: (value: string) => (
                              <Text strong copyable={{ text: value }}>{observedText(value)}</Text>
                            ),
                          },
                          {
                            title: L("r4.assets.columnConfidence"),
                            dataIndex: "confidence",
                            width: 110,
                            render: (value: number | null) => value == null
                              ? <Tag>{L("r3.common.unknown")}</Tag>
                              : <Tag color={value >= 0.8 ? "green" : value >= 0.5 ? "blue" : "gold"}>{formatPercent(value)}</Tag>,
                          },
                          {
                            title: L("r4.assets.columnSources"),
                            key: "sources",
                            width: 220,
                            render: (_value, record) => (
                              <Space size={[4, 4]} wrap>
                                <Tag>{L("r4.assets.runCount", { count: formatCount(record.run_ids.length) })}</Tag>
                                {record.capabilities.slice(0, 2).map((item) => (
                                  <Tag key={item} title={item}>{runtimeV3CapabilityLabel(L, item)}</Tag>
                                ))}
                                {record.capabilities.length > 2 ? (
                                  <Tag title={record.capabilities.slice(2).join(", ")}>
                                    +{record.capabilities.length - 2}
                                  </Tag>
                                ) : null}
                              </Space>
                            ),
                          },
                          {
                            title: L("r4.assets.columnEvidence"),
                            dataIndex: "evidence_ids",
                            width: 100,
                            render: (value: string[]) => (
                              <Tag>{L("r4.assets.evidenceCount", { count: formatCount(value.length) })}</Tag>
                            ),
                          },
                          {
                            title: L("r4.assets.columnLastSeen"),
                            dataIndex: "last_seen_at",
                            width: 170,
                            render: (value: string) => formatTimestamp(value),
                          },
                          {
                            title: "",
                            key: "inspect",
                            width: 110,
                            render: (_value, record) => <Button size="small" type="link" onClick={() => setSelectedAsset(record)}>{L("r4.assets.inspect")}</Button>,
                          },
                        ]}
                      />
                    ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r4.assets.noAssets")} />}
                  </>
                ),
              },
              {
                key: "coverage",
                label: L("r4.assets.tabCoverage"),
                children: (
                  <div className="r4-coverage-surface">
                    <ProductCoverageMatrix dimensions={attackPerspective?.dimensions || []} />
                    <div className="r4-surface-toolbar">
                      <Select
                        allowClear
                        value={coverageState || undefined}
                        placeholder={L("r4.assets.filterCoverageState")}
                        options={[
                          ...["observed", "observed_negative", "unknown", "blocked", "unavailable"].map((value) => ({
                            value,
                            label: L(`r4.coverage.state.${value}`),
                          })),
                        ]}
                        onChange={(value) => {
                          setCoverageState(value || "");
                          coveragePaging.reset();
                        }}
                      />
                    </div>
                    {filteredCoverage.length ? (
                      <Table<ProductCoverageRecord>
                        rowKey="coverage_key"
                        size="small"
                        pagination={coveragePaging.pagination}
                        dataSource={filteredCoverage}
                        scroll={{ x: 1120 }}
                        columns={[
                          { title: L("r4.assets.columnSurface"), dataIndex: "surface", width: 150 },
                          { title: L("r4.assets.columnSubject"), dataIndex: "subject", width: 180 },
                          {
                            title: L("r4.assets.columnState"),
                            dataIndex: "state",
                            width: 140,
                            render: (value: string) => <Tag>{L(`r4.coverage.state.${value}`)}</Tag>,
                          },
                          {
                            title: L("r4.assets.columnObservations"),
                            dataIndex: "observation_count",
                            width: 90,
                            render: (value: number) => formatCount(value),
                          },
                          {
                            title: L("r4.assets.columnEvidence"),
                            dataIndex: "evidence_ids",
                            width: 90,
                            render: (value: string[]) => formatCount(value.length),
                          },
                          {
                            title: L("r4.assets.columnArtifacts"),
                            dataIndex: "artifact_ids",
                            width: 90,
                            render: (value: string[]) => formatCount(value.length),
                          },
                          {
                            title: L("r4.assets.columnSummary"),
                            dataIndex: "summary",
                            width: 240,
                            render: (value: string) => observedText(value),
                          },
                          {
                            title: L("r4.assets.columnRuns"),
                            dataIndex: "run_ids",
                            width: 110,
                            render: (value: string[]) => <Tag title={value.join(", ")}>{formatCount(value.length)}</Tag>,
                          },
                          {
                            title: L("r4.assets.columnLastSeen"),
                            dataIndex: "last_observed_at",
                            width: 170,
                            render: (value: string) => formatTimestamp(value),
                          },
                        ]}
                      />
                    ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L(coverage.length ? "r4.assets.noMatchingCoverage" : "r4.assets.noCoverage")} />}
                  </div>
                ),
              },
              {
                key: "findings",
                label: `${L("r4.assets.tabFindings")} · ${formatCount(findings.length)}`,
                children: findings.length ? (
                  <Table
                    rowKey="record_id"
                    size="small"
                    pagination={findingsPaging.pagination}
                    dataSource={findings}
                    scroll={{ x: 920 }}
                    columns={[
                      {
                        title: L("r4.assets.columnValue"),
                        dataIndex: "title",
                        render: (value: string, record) => (
                          <div>
                            <strong>{observedText(value || record.summary || record.finding_id)}</strong>
                            <Text type="secondary">{observedText(record.summary)}</Text>
                          </div>
                        ),
                      },
                      { title: L("r4.assets.provenanceRunIds"), dataIndex: "run_id", width: 190 },
                      {
                        title: L("r4.assets.columnEvidence"),
                        dataIndex: "evidence_ids",
                        width: 110,
                        render: (value: string[]) => formatCount(value.length),
                      },
                      {
                        title: L("r4.assets.columnArtifacts"),
                        dataIndex: "artifact_ids",
                        width: 90,
                        render: (value: string[]) => formatCount(value.length),
                      },
                      {
                        title: L("r4.assets.columnLastSeen"),
                        dataIndex: "created_at",
                        width: 170,
                        render: (value: string) => formatTimestamp(value),
                      },
                      {
                        title: "",
                        key: "proof",
                        width: 130,
                        render: (_value, record) => (
                          <Button
                            size="small"
                            type="link"
                            onClick={() => {
                              rememberSelectedRun(record.run_id);
                              onOpenWorkspace?.("reports");
                            }}
                          >
                            {L("r4.assets.viewProof")}
                          </Button>
                        ),
                      },
                    ]}
                  />
                ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r4.assets.noFindings")} />,
              },
              {
                key: "relations",
                label: `${L("r4.assets.tabRelations")} · ${formatCount(relationProjection?.total || 0)}`,
                children: relationsQuery.isLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} />
                  : relationsQuery.isError ? <ProductMessagePanel tone="warning" title={L("r4.assets.relationsUnavailable")} description={userFacingErrorMessage(relationsQuery.error, L)} />
                    : <ProductRelationPanel relations={relations} truncated={Boolean(relationProjection?.truncated)} total={relationProjection?.total || 0} onInspect={setSelectedRelation} />,
              },
            ]}
          />
        </section>
      )}

      <Drawer
        open={Boolean(selectedAsset)}
        width={480}
        title={L("r4.assets.provenanceTitle")}
        onClose={() => setSelectedAsset(null)}
      >
        {selectedAsset ? (
          <div className="r4-asset-detail">
            <Descriptions
              size="small"
              column={1}
              bordered
              items={[
                { key: "type", label: L("r4.assets.columnType"), children: runtimeV3AssetTypeLabel(L, selectedAsset.asset_type) },
                { key: "value", label: L("r4.assets.columnValue"), children: observedText(selectedAsset.value) },
                { key: "confidence", label: L("r4.assets.columnConfidence"), children: selectedAsset.confidence == null ? L("r3.common.unknown") : formatPercent(selectedAsset.confidence) },
                { key: "first", label: L("r4.assets.firstSeen"), children: formatTimestamp(selectedAsset.first_seen_at) },
                { key: "last", label: L("r4.assets.columnLastSeen"), children: formatTimestamp(selectedAsset.last_seen_at) },
                {
                  key: "runs",
                  label: L("r4.assets.provenanceRunIds"),
                  children: selectedAsset.run_ids.length ? (
                    <Space wrap>
                      {selectedAsset.run_ids.map((runId) => (
                        <Button
                          key={runId}
                          size="small"
                          type="link"
                          onClick={() => {
                            rememberSelectedRun(runId);
                            onOpenWorkspace?.("project_tasks");
                          }}
                        >
                          {runId}
                        </Button>
                      ))}
                    </Space>
                  ) : L("r3.common.notAvailable"),
                },
                { key: "observations", label: L("r4.assets.provenanceObservationIds"), children: selectedAsset.observation_ids.join(", ") || L("r3.common.notAvailable") },
                { key: "evidence", label: L("r4.assets.provenanceEvidenceIds"), children: selectedAsset.evidence_ids.join(", ") || L("r3.common.notAvailable") },
                { key: "artifacts", label: L("r4.assets.provenanceArtifactIds"), children: selectedAsset.artifact_ids.join(", ") || L("r3.common.notAvailable") },
                {
                  key: "capabilities",
                  label: L("r4.assets.provenanceCapabilities"),
                  children: selectedAsset.capabilities.length
                    ? selectedAsset.capabilities.map((item) => runtimeV3CapabilityLabel(L, item)).join("、")
                    : L("r3.common.notAvailable"),
                },
              ]}
            />
            {selectedAsset.run_ids.length ? (
              <Button
                onClick={() => {
                  rememberSelectedRun(selectedAsset.run_ids[0]);
                  onOpenWorkspace?.("reports");
                }}
              >
                {L("r4.assets.viewSourceReport")}
              </Button>
            ) : null}
            <ProductResultPanel
              label={runtimeV3AssetTypeLabel(L, selectedAsset.asset_type)}
              view={{
                result_kind: selectedAsset.asset_type,
                structured: selectedAsset.attributes,
                provenance: {
                  run_ids: selectedAsset.run_ids,
                  evidence_ids: selectedAsset.evidence_ids,
                  capabilities: selectedAsset.capabilities,
                },
              }}
            />
          </div>
        ) : null}
      </Drawer>

      <Drawer
        open={Boolean(selectedRelation)}
        width={520}
        title={L("r4.assets.provenanceTitle")}
        onClose={() => setSelectedRelation(null)}
      >
        <RelationProvenance relation={selectedRelation} />
      </Drawer>
    </div>
  );
}

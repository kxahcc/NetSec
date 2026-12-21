import {
  BookOutlined,
  CheckCircleOutlined,
  ClockCircleOutlined,
  ExperimentOutlined,
  ReloadOutlined,
  SearchOutlined,
  SettingOutlined,
  ThunderboltOutlined,
  WarningOutlined,
} from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Empty,
  Input,
  Pagination,
  Segmented,
  Select,
  Space,
  Tag,
  Typography,
} from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../../api";
import { ProductLoadingPanel } from "../../components/product-state-panel";
import { WorkspaceOverview } from "../../components/product-workspace";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { formatCount } from "../../product/number-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { netsecQueryKeys } from "../../product/query-keys";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  MCPConnectorProbeResponse,
  ResourceCatalogHealth,
  ResourceCatalogKind,
} from "../../types";
import { ResourceCatalogCard } from "./ResourceCatalogCard";
import { catalogItems, issueColor, localizeKnown } from "./resource-catalog-display";

const { Paragraph, Text } = Typography;
const PAGE_SIZE = 18;

type KindFilter = "all" | ResourceCatalogKind;
type HealthFilter = "all" | ResourceCatalogHealth;

export function ResourceCatalogPage({
  onOpenWorkspace,
}: {
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [healthFilter, setHealthFilter] = useState<HealthFilter>("all");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);

  const catalogQuery = useQuery({
    queryKey: productQueryKeys.resourceCatalog,
    queryFn: () => productApi.getResourceCatalog(),
    refetchInterval: 30_000,
  });
  const catalog = catalogQuery.data;
  const allItems = useMemo(() => catalogItems(catalog), [catalog]);

  const probeMutation = useMutation({
    mutationFn: async (serverId: string) => api.probeMcpConnector(serverId, {
      actor_id: "operator",
      timeout_seconds: 10,
      discover_tools: true,
      persist_discovered_tools: true,
      protocol_version: "2025-11-25",
      reason: "operator probed external MCP server from Resource Catalog",
    }) as Promise<MCPConnectorProbeResponse>,
    onSuccess: async (result, serverId) => {
      const probeStatus = result.status === "ok"
        ? "ok"
        : result.status === "blocked"
          ? "blocked"
          : "failed";
      message.success(L("v44.resources.card.probeSuccess", {
        id: serverId,
        status: localizeKnown(L, `v44.resources.card.probeStatus.${probeStatus}`),
        count: result.tool_count,
      }));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: productQueryKeys.resourceCatalog }),
        queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.mcpConnectors }),
        queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.toolInventory }),
      ]);
    },
    onError: (error) => {
      message.error(`${L("v44.resources.card.probeFailed")} ${userFacingErrorMessage(error, L)}`);
    },
  });

  const filteredItems = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return allItems.filter((item) => {
      if (kindFilter !== "all" && item.resource_kind !== kindFilter) return false;
      if (healthFilter !== "all" && item.health !== healthFilter) return false;
      if (!needle) return true;
      return [
        item.resource_id,
        item.title,
        item.description,
        item.capability_summary,
        item.source,
        item.status,
        ...item.tools,
        ...item.tags,
        ...item.issue_codes,
        ...item.project_ids,
      ].some((value) => value.toLowerCase().includes(needle));
    });
  }, [allItems, healthFilter, kindFilter, search]);

  const pageCount = Math.max(1, Math.ceil(filteredItems.length / PAGE_SIZE));
  useEffect(() => {
    setPage(1);
  }, [kindFilter, healthFilter, search]);
  useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);

  const visibleItems = filteredItems.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const totalResources = catalog
    ? catalog.metrics.mcp_connectors + catalog.metrics.skills + catalog.metrics.knowledge_collections
    : null;
  const retrieval = catalog?.knowledge_retrieval;
  const retrievalStrategy = retrieval
    ? localizeKnown(L, `v44.resources.retrieval.${retrieval.strategy}`)
    : L("runtimeV3.status.unknown");

  const refresh = () => {
    void catalogQuery.refetch();
  };

  const clearFilters = () => {
    setKindFilter("all");
    setHealthFilter("all");
    setSearch("");
  };

  const healthOptions: Array<{ value: HealthFilter; label: string }> = [
    { value: "all", label: L("v44.resources.toolbar.all") },
    { value: "available", label: L("v44.resources.health.available") },
    { value: "degraded", label: L("v44.resources.health.degraded") },
    { value: "pending_approval", label: L("v44.resources.health.pending_approval") },
    { value: "disabled", label: L("v44.resources.health.disabled") },
    { value: "blocked", label: L("v44.resources.health.blocked") },
  ];

  return (
    <div className="span-12 v44-resources-page">
      <WorkspaceOverview
        eyebrow={L("v44.resources.eyebrow")}
        title={L("v44.resources.title")}
        description={L("v44.resources.description")}
        metrics={[
          { label: L("v44.resources.metric.total"), value: totalResources === null ? "—" : formatCount(totalResources) },
          { label: L("v44.resources.metric.healthy"), value: catalog ? formatCount(catalog.metrics.healthy_items) : "—" },
          { label: L("v44.resources.metric.attention"), value: catalog ? formatCount(catalog.metrics.attention_items) : "—" },
          { label: L("v44.resources.metric.projects"), value: catalog ? formatCount(catalog.metrics.project_count) : "—" },
        ]}
        actions={(
          <Button icon={<ReloadOutlined />} loading={catalogQuery.isFetching} onClick={refresh}>
            {L("r3.common.refresh")}
          </Button>
        )}
      />

      {catalogQuery.isLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {catalogQuery.isError ? (
        <Alert
          type="error"
          showIcon
          message={L("v44.resources.loadFailed")}
          description={userFacingErrorMessage(catalogQuery.error, L)}
          action={<Button size="small" onClick={refresh}>{L("r3.common.retry")}</Button>}
        />
      ) : null}

      {catalog && retrieval ? (
        <section className="panel span-12 v44-retrieval-panel">
          <div className="v44-retrieval-head">
            <div className="v44-retrieval-icon"><ExperimentOutlined /></div>
            <div>
              <strong>{L("v44.resources.retrieval.title")}</strong>
              <Paragraph type="secondary">{retrievalStrategy}</Paragraph>
            </div>
          </div>
          <Space wrap className="v44-retrieval-tags">
            <Tag icon={retrieval.graph_expansion_enabled ? <CheckCircleOutlined /> : <WarningOutlined />} color={retrieval.graph_expansion_enabled ? "green" : "default"}>
              {retrieval.graph_expansion_enabled ? L("v44.resources.retrieval.graphOn") : L("v44.resources.retrieval.graphOff")}
            </Tag>
            <Tag icon={retrieval.semantic_provider_available ? <CheckCircleOutlined /> : <ClockCircleOutlined />} color={retrieval.semantic_provider_available ? "green" : "default"}>
              {retrieval.semantic_provider_available ? L("v44.resources.retrieval.semanticOn") : L("v44.resources.retrieval.semanticOff")}
            </Tag>
            <Tag icon={retrieval.reranker_available ? <CheckCircleOutlined /> : <ClockCircleOutlined />} color={retrieval.reranker_available ? "green" : "default"}>
              {retrieval.reranker_available ? L("v44.resources.retrieval.rerankerOn") : L("v44.resources.retrieval.rerankerOff")}
            </Tag>
            {retrieval.issue_codes.map((code) => (
              <Tag key={code} color={issueColor(code)}>
                {localizeKnown(L, `v44.resources.issue.${code}`)}
              </Tag>
            ))}
          </Space>
        </section>
      ) : null}

      {catalog ? (
        <section className="panel span-12 v44-catalog-panel">
          <div className="v44-catalog-head">
            <div>
              <h2>{L("v44.resources.inventoryTitle")}</h2>
            </div>
            <Text type="secondary">
              {L("v44.resources.toolbar.resultCount", {
                shown: filteredItems.length,
                total: allItems.length,
              })}
            </Text>
          </div>

          <div className="v44-catalog-toolbar">
            <Input
              allowClear
              className="v44-catalog-search"
              value={search}
              prefix={<SearchOutlined />}
              placeholder={L("v44.resources.toolbar.search")}
              aria-label={L("v44.resources.toolbar.search")}
              onChange={(event) => setSearch(event.target.value)}
            />
            <Segmented
              value={kindFilter}
              onChange={(value) => setKindFilter(value as KindFilter)}
              options={[
                { value: "all", label: L("v44.resources.toolbar.all") },
                { value: "mcp_connector", label: L("v44.resources.kind.mcp_connector") },
                { value: "skill", label: L("v44.resources.kind.skill") },
                { value: "knowledge_collection", label: L("v44.resources.kind.knowledge_collection") },
              ]}
            />
            <Select
              className="v44-catalog-health-filter"
              value={healthFilter}
              options={healthOptions}
              aria-label={L("v44.resources.toolbar.health")}
              onChange={(value) => setHealthFilter(value as HealthFilter)}
            />
            {kindFilter !== "all" || healthFilter !== "all" || search ? (
              <Button type="text" onClick={clearFilters}>{L("v44.resources.toolbar.clear")}</Button>
            ) : null}
          </div>

          {!allItems.length ? (
            <div className="v44-resource-empty">
              <Empty description={L("v44.resources.empty.title")} />
              <Paragraph type="secondary">{L("v44.resources.empty.hint")}</Paragraph>
              <Space wrap>
                <Button icon={<SettingOutlined />} onClick={() => onOpenWorkspace?.("settings")}>
                  {L("v44.resources.empty.goSettings")}
                </Button>
                <Button icon={<ThunderboltOutlined />} onClick={() => onOpenWorkspace?.("skills")}>
                  {L("v44.resources.empty.goSkills")}
                </Button>
                <Button icon={<BookOutlined />} onClick={() => onOpenWorkspace?.("knowledge")}>
                  {L("v44.resources.empty.goKnowledge")}
                </Button>
              </Space>
            </div>
          ) : !filteredItems.length ? (
            <div className="v44-resource-empty">
              <Empty description={L("v44.resources.filterEmpty.title")} />
              <Paragraph type="secondary">{L("v44.resources.filterEmpty.hint")}</Paragraph>
              <Button onClick={clearFilters}>{L("v44.resources.toolbar.clear")}</Button>
            </div>
          ) : (
            <>
              <div className="v44-resource-grid">
                {visibleItems.map((item) => (
                  <ResourceCatalogCard
                    key={`${item.resource_kind}:${item.resource_id}`}
                    item={item}
                    probing={probeMutation.isPending && probeMutation.variables === item.resource_id}
                    onProbe={() => probeMutation.mutate(item.resource_id)}
                    onOpenWorkspace={onOpenWorkspace}
                  />
                ))}
              </div>
              {filteredItems.length > PAGE_SIZE ? (
                <div className="v44-catalog-pagination">
                  <Pagination
                    current={page}
                    pageSize={PAGE_SIZE}
                    total={filteredItems.length}
                    showSizeChanger={false}
                    onChange={setPage}
                  />
                </div>
              ) : null}
            </>
          )}
        </section>
      ) : null}
    </div>
  );
}

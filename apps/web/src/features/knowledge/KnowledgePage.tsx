import { useState, type ComponentProps } from "react";
import { Button, Space, Switch, Tabs } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { KnowledgeCatalogPanel, KnowledgeGatewayPanel } from "../../components/knowledge-board";
import { netsecQueryKeys } from "../../product/query-keys";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import { KnowledgeDocumentWorkspace } from "./KnowledgeDocumentWorkspace";
import { KnowledgeGraphWorkspace } from "./KnowledgeGraphWorkspace";
import { KnowledgeRetrievalWorkspace } from "./KnowledgeRetrievalWorkspace";
import "./knowledge.css";

type KnowledgeGatewayPanelProps = ComponentProps<typeof KnowledgeGatewayPanel>;
type KnowledgeCatalogPanelProps = ComponentProps<typeof KnowledgeCatalogPanel>;

export function KnowledgePage({
  L,
  t,
  sourceCount,
  indexRunCount,
  onlineResultCount,
  missionAvailable,
  onRefresh,
  gatewayProps,
  catalogProps,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  sourceCount: number;
  indexRunCount: number;
  onlineResultCount: number;
  missionAvailable: boolean;
  onRefresh: () => void;
  gatewayProps: KnowledgeGatewayPanelProps;
  catalogProps: KnowledgeCatalogPanelProps;
}) {
  const [retrievalHitCount, setRetrievalHitCount] = useState(0);
  const [indexRunsOffset, setIndexRunsOffset] = useState(50);
  const [indexRunsLoadMoreEnabled, setIndexRunsLoadMoreEnabled] = useState(false);
  const queryClient = useQueryClient();
  const runtimeQuery = useQuery({
    queryKey: ["netsec", "agent-runtime-config"],
    queryFn: () =>
      api.agentRuntimeConfig() as Promise<{
        config: {
          enable_knowledge_default: boolean;
          enable_agent_reranker_default: boolean;
          enable_agent_query_rewrite_default: boolean;
        };
      }>,
  });
  const indexRunsQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeIndexRuns,
    queryFn: () => api.knowledgeIndexRuns({ limit: 50 }) as Promise<{ index_runs?: any[] }>,
    refetchInterval: 10000,
  });
  const moreIndexRunsQuery = useQuery({
    queryKey: [...netsecQueryKeys.global.knowledgeIndexRuns, { offset: indexRunsOffset }],
    queryFn: () =>
      api.knowledgeIndexRuns({ limit: 50, offset: indexRunsOffset }) as Promise<{ index_runs?: any[] }>,
    enabled: indexRunsLoadMoreEnabled,
  });
  const visibleIndexRuns = [
    ...(indexRunsQuery.data?.index_runs || []),
    ...(moreIndexRunsQuery.data?.index_runs || []),
  ].filter((run, index, array) => array.findIndex((item) => item.index_id === run.index_id) === index);
  const hasMoreIndexRuns = ((moreIndexRunsQuery.data?.index_runs ?? indexRunsQuery.data?.index_runs)?.length || 0) === 50;
  const saveRuntime = useMutation({
    mutationFn: (update: {
      enable_knowledge_default?: boolean;
      enable_agent_reranker_default?: boolean;
      enable_agent_query_rewrite_default?: boolean;
    }) =>
      api.updateAgentRuntimeConfig({
        ...update,
        actor_id: "operator",
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["netsec", "agent-runtime-config"] });
    },
  });
  const knowledgeEnabled = runtimeQuery.data?.config.enable_knowledge_default ?? true;
  const agentRerankerEnabled = runtimeQuery.data?.config.enable_agent_reranker_default ?? true;
  const agentQueryRewriteEnabled = runtimeQuery.data?.config.enable_agent_query_rewrite_default ?? true;

  return (
    <>
      <WorkspaceOverview
        eyebrow="Knowledge"
        title={L("generated.knowledgeBaseAndNetworkCitations")}
        description={L("generated.knowledgeIsConnectedToAgentContextByDefaultUseThisPageFor")}
        metrics={[
          { label: L("generated.sources"), value: String(sourceCount) },
          { label: L("generated.hits"), value: String(retrievalHitCount) },
          { label: L("generated.indexRuns.274e3ded"), value: String(indexRunCount) },
          { label: L("generated.networkResults"), value: String(onlineResultCount) },
        ]}
        actions={
          <Space wrap>
            <Switch
              size="small"
              checked={knowledgeEnabled}
              loading={saveRuntime.isPending}
              onChange={(checked) => saveRuntime.mutate({ enable_knowledge_default: checked })}
            />
            <span>{L("ui.knowledgeRetrievalEnabled")}</span>
            <Switch
              size="small"
              checked={agentRerankerEnabled}
              loading={saveRuntime.isPending}
              onChange={(checked) => saveRuntime.mutate({ enable_agent_reranker_default: checked })}
            />
            <span>{L("ui.agentRerankerEnabled")}</span>
            <Switch
              size="small"
              checked={agentQueryRewriteEnabled}
              loading={saveRuntime.isPending}
              onChange={(checked) => saveRuntime.mutate({ enable_agent_query_rewrite_default: checked })}
            />
            <span>{L("ui.agentQueryRewriteEnabled")}</span>
            <Button onClick={onRefresh}>{t("common.refresh")}</Button>
          </Space>
        }
      />
      <AdvancedSection
        title={L("generated.knowledgeRecentIndexRuns")}
        meta={`${visibleIndexRuns.length} ${L("generated.indexRuns.274e3ded")}`}
        className="span-12 knowledge-index-runs-section"
        defaultOpen={Boolean(visibleIndexRuns.length)}
      >
        {visibleIndexRuns.length ? (
          <div className="knowledge-index-runs">
            {visibleIndexRuns.slice(0, 8).map((run: any) => (
              <div className="knowledge-index-run-card" key={run.index_id}>
                <div className="knowledge-index-run-card-head">
                  <span className="knowledge-index-run-backend">{run.backend}</span>
                  <span className="knowledge-index-run-time">
                    {run.created_at ? new Date(run.created_at).toLocaleString() : "-"}
                  </span>
                </div>
                <div className="knowledge-index-run-stats">
                  <span>{L("generated.sources")}: {run.source_count}</span>
                  <span>{L("generated.chunks")}: {run.chunk_count}</span>
                  <span>{L("generated.embeddings")}: {run.embedding_count ?? 0}</span>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="muted">{L("generated.noIndexRunYetConfigureKnowledgeStorageAndRebuildTheIndex")}</p>
        )}
        {hasMoreIndexRuns ? (
          <Button
            size="small"
            loading={moreIndexRunsQuery.isFetching}
            onClick={() => {
              setIndexRunsLoadMoreEnabled(true);
              setIndexRunsOffset((value) => value + 50);
            }}
          >
            {t("common.loadMore")}
          </Button>
        ) : null}
      </AdvancedSection>
      <Tabs
        className="knowledge-main-tabs"
        defaultActiveKey="documents"
        // Keep visited workspaces mounted so query text, selected citations,
        // graph focus and in-flight review state survive tab switches. Tabs
        // still mount lazily on first visit, avoiding extra initial requests.
        destroyOnHidden={false}
        items={[
          {
            key: "documents",
            label: t("knowledge.tabs.documents"),
            children: <KnowledgeDocumentWorkspace />,
          },
          {
            key: "retrieval",
            label: t("knowledge.tabs.retrieval"),
            children: (
              <KnowledgeRetrievalWorkspace
                selectedKnowledgeRefs={gatewayProps.selectedKnowledgeRefs}
                onToggleMissionKnowledge={gatewayProps.toggleKnowledgeForMission}
                missionAvailable={missionAvailable}
                onResultCountChange={setRetrievalHitCount}
              />
            ),
          },
          {
            key: "graph",
            label: t("knowledge.tabs.graph"),
            children: <KnowledgeGraphWorkspace />,
          },
        ]}
      />
    </>
  );
}

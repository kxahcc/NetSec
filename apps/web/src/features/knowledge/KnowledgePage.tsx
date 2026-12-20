import { useState } from "react";
import { Button, Space, Tabs } from "antd";
import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import { ProjectResourceBindingPanel } from "../../components/project-resource-binding-panel";
import { useI18n } from "../../i18n";
import { netsecQueryKeys } from "../../product/query-keys";
import { formatTimestamp } from "../../product/time-format";
import type { KnowledgeIndexRunListResponse } from "../../types";
import { KnowledgeDocumentWorkspace } from "./KnowledgeDocumentWorkspace";
import { KnowledgeGraphWorkspace } from "./KnowledgeGraphWorkspace";
import { KnowledgeRetrievalWorkspace } from "./KnowledgeRetrievalWorkspace";
import "./knowledge.css";

const INDEX_RUN_PAGE_SIZE = 50;

export function KnowledgePage() {
  const { L, t } = useI18n();
  const [retrievalHitCount, setRetrievalHitCount] = useState(0);
  const queryClient = useQueryClient();
  const catalogQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeCatalog,
    queryFn: () => api.knowledgeCatalog() as Promise<{ entries: unknown[] }>,
    refetchInterval: 30_000,
  });
  const indexRunsQuery = useInfiniteQuery({
    queryKey: [...netsecQueryKeys.global.knowledgeIndexRuns, "paged"],
    queryFn: ({ pageParam }) =>
      api.knowledgeIndexRuns({
        limit: INDEX_RUN_PAGE_SIZE,
        offset: pageParam,
      }) as Promise<KnowledgeIndexRunListResponse>,
    initialPageParam: 0,
    getNextPageParam: (lastPage, allPages) =>
      lastPage.index_runs.length === INDEX_RUN_PAGE_SIZE
        ? allPages.length * INDEX_RUN_PAGE_SIZE
        : undefined,
    refetchInterval: 10_000,
  });
  const visibleIndexRuns = (indexRunsQuery.data?.pages || [])
    .flatMap((page) => page.index_runs)
    .filter((run, index, array) => array.findIndex((item) => item.index_id === run.index_id) === index);
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeCatalog });
    void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeIndexRuns });
  };

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("knowledge.eyebrow")}
        title={L("generated.knowledgeBaseAndNetworkCitations")}
        description={L("generated.knowledgeIsConnectedToAgentContextByDefaultUseThisPageFor")}
        metrics={[
          { label: L("generated.sources"), value: String(catalogQuery.data?.entries?.length || 0) },
          { label: L("knowledge.currentRetrievalHits"), value: String(retrievalHitCount) },
          { label: L("generated.indexRuns.274e3ded"), value: String(visibleIndexRuns.length) },
        ]}
        actions={(
          <Space wrap>
            <Button onClick={refresh}>{t("common.refresh")}</Button>
          </Space>
        )}
      />
      <AdvancedSection
        title={L("generated.knowledgeRecentIndexRuns")}
        meta={`${visibleIndexRuns.length} ${L("generated.indexRuns.274e3ded")}`}
        className="span-12 knowledge-index-runs-section"
        defaultOpen={Boolean(visibleIndexRuns.length)}
      >
        {visibleIndexRuns.length ? (
          <div className="knowledge-index-runs">
            {visibleIndexRuns.slice(0, 8).map((run) => (
              <div className="knowledge-index-run-card" key={run.index_id}>
                <div className="knowledge-index-run-card-head">
                  <span className="knowledge-index-run-backend">{run.backend}</span>
                  <span className="knowledge-index-run-time">
                    {run.created_at ? formatTimestamp(run.created_at) : "-"}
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
        {indexRunsQuery.hasNextPage ? (
          <Button
            size="small"
            loading={indexRunsQuery.isFetchingNextPage}
            disabled={indexRunsQuery.isFetchingNextPage}
            onClick={() => void indexRunsQuery.fetchNextPage()}
          >
            {t("common.loadMore")}
          </Button>
        ) : null}
      </AdvancedSection>
      <Tabs
        className="knowledge-main-tabs"
        defaultActiveKey="documents"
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
            children: <KnowledgeRetrievalWorkspace onResultCountChange={setRetrievalHitCount} />,
          },
          {
            key: "graph",
            label: t("knowledge.tabs.graph"),
            children: <KnowledgeGraphWorkspace />,
          },
        ]}
      />
      <ProjectResourceBindingPanel category="knowledge_collections" />
    </>
  );
}

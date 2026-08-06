import { useState, type ComponentProps } from "react";
import { Button, Space, Switch, Tabs } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { KnowledgeCatalogPanel, KnowledgeGatewayPanel } from "../../components/knowledge-board";
import { WorkspaceOverview } from "../../components/product-workspace";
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
  const queryClient = useQueryClient();
  const runtimeQuery = useQuery({
    queryKey: ["netsec", "agent-runtime-config"],
    queryFn: () => api.agentRuntimeConfig() as Promise<{ config: { enable_knowledge_default: boolean } }>,
  });
  const indexRunsQuery = useQuery({
    queryKey: ["netsec", "knowledge", "index-runs"],
    queryFn: () => api.knowledgeIndexRuns() as Promise<{ index_runs?: any[] }>,
    refetchInterval: 10000,
  });
  const saveRuntime = useMutation({
    mutationFn: (enabled: boolean) =>
      api.updateAgentRuntimeConfig({
        enable_knowledge_default: enabled,
        actor_id: "operator",
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["netsec", "agent-runtime-config"] });
    },
  });
  const knowledgeEnabled = runtimeQuery.data?.config.enable_knowledge_default ?? true;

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
              onChange={(checked) => saveRuntime.mutate(checked)}
            />
            <span>启用知识库检索（默认）</span>
            <Button onClick={onRefresh}>{t("common.refresh")}</Button>
          </Space>
        }
      />
      {(indexRunsQuery.data?.index_runs || []).length ? (
        <div className="knowledge-index-runs">
          <h4>{L("generated.knowledgeRecentIndexRuns")}</h4>
          {(indexRunsQuery.data?.index_runs || []).slice(0, 5).map((run: any) => (
            <div key={run.index_id}>
              {run.backend} · sources={run.source_count} · chunks={run.chunk_count} ·{" "}
              {new Date(run.created_at).toLocaleString()}
            </div>
          ))}
        </div>
      ) : null}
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

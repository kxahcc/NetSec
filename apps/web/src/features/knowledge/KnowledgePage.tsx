import type { ComponentProps } from "react";
import { Button, Tabs } from "antd";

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
  hitCount,
  indexRunCount,
  onlineResultCount,
  onRefresh,
  gatewayProps,
  catalogProps,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  sourceCount: number;
  hitCount: number;
  indexRunCount: number;
  onlineResultCount: number;
  onRefresh: () => void;
  gatewayProps: KnowledgeGatewayPanelProps;
  catalogProps: KnowledgeCatalogPanelProps;
}) {
  return (
    <>
      <WorkspaceOverview
        eyebrow="Knowledge"
        title={L("generated.knowledgeBaseAndNetworkCitations")}
        description={L("generated.knowledgeIsConnectedToAgentContextByDefaultUseThisPageFor")}
        metrics={[
          { label: L("generated.sources"), value: String(sourceCount) },
          { label: L("generated.hits"), value: String(hitCount) },
          { label: L("generated.indexRuns.274e3ded"), value: String(indexRunCount) },
          { label: L("generated.networkResults"), value: String(onlineResultCount) },
        ]}
        actions={<Button onClick={onRefresh}>{t("common.refresh")}</Button>}
      />
      <Tabs
        className="knowledge-main-tabs"
        defaultActiveKey="documents"
        destroyOnHidden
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

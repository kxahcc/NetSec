import { useState, type ComponentProps } from "react";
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
        actions={<Button onClick={onRefresh}>{t("common.refresh")}</Button>}
      />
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

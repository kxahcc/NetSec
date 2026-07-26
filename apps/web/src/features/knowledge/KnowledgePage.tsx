import type { ComponentProps } from "react";
import { Button, Space } from "antd";

import { KnowledgeCatalogPanel, KnowledgeGatewayPanel } from "../../components/knowledge-board";
import { WorkspaceOverview } from "../../components/product-workspace";

type KnowledgeGatewayPanelProps = ComponentProps<typeof KnowledgeGatewayPanel>;
type KnowledgeCatalogPanelProps = ComponentProps<typeof KnowledgeCatalogPanel>;

export function KnowledgePage({
  L,
  t,
  sourceCount,
  hitCount,
  indexRunCount,
  indexStorageReady,
  onlineResultCount,
  onOpenWorkspace,
  onRefresh,
  gatewayProps,
  catalogProps,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  sourceCount: number;
  hitCount: number;
  indexRunCount: number;
  indexStorageReady: boolean;
  onlineResultCount: number;
  onOpenWorkspace?: (workspace: "cockpit" | "settings" | "runtime" | "assets" | "host" | "reports" | "knowledge" | "skills") => void;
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
      <KnowledgeNextStepCard
        L={L}
        sourceCount={sourceCount}
        hitCount={hitCount}
        indexRunCount={indexRunCount}
        indexStorageReady={indexStorageReady}
        onlineResultCount={onlineResultCount}
        onOpenWorkspace={onOpenWorkspace}
        onSearchCurrentContext={() =>
          gatewayProps.runAction(() => gatewayProps.searchKnowledge(true), L("generated.currentTaskContextRetrievalFailed"))
        }
        onReindex={() => catalogProps.runAction(catalogProps.reindexKnowledge, L("generated.reindexFailed"))}
      />
      <KnowledgeGatewayPanel {...gatewayProps} />
      <KnowledgeCatalogPanel {...catalogProps} />
    </>
  );
}

function KnowledgeNextStepCard({
  L,
  sourceCount,
  hitCount,
  indexRunCount,
  indexStorageReady,
  onlineResultCount,
  onOpenWorkspace,
  onSearchCurrentContext,
  onReindex,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  sourceCount: number;
  hitCount: number;
  indexRunCount: number;
  indexStorageReady: boolean;
  onlineResultCount: number;
  onOpenWorkspace?: (workspace: "cockpit" | "settings" | "runtime" | "assets" | "host" | "reports" | "knowledge" | "skills") => void;
  onSearchCurrentContext: () => void;
  onReindex: () => void;
}) {
  if (!sourceCount && !onlineResultCount) {
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">Knowledge</p>
          <h3>{L("generated.prepareSearchableKnowledgeFirst")}</h3>
          <p>{L("generated.importProjectDocsToolNotesOrFetchWebpagesSoAgentsCanCite")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={() => onOpenWorkspace?.("settings")}>
            {L("generated.checkKnowledgeSettings")}
          </Button>
        </Space>
      </section>
    );
  }

  if (sourceCount && !indexRunCount) {
    if (!indexStorageReady) {
      return (
        <section className="panel span-12 task-next-step-card">
          <div>
            <p className="eyebrow">Knowledge</p>
            <h3>{L("generated.fileRetrievalIsAvailableTheProductionVectorIndexIsNotConnected")}</h3>
            <p>{L("generated.builtInFileRetrievalRemainsAvailableOnKaliConnectPostgresqlPgvectorAnd")}</p>
          </div>
          <Space wrap>
            <Button type="primary" onClick={onSearchCurrentContext}>{L("generated.retrieveForThisTask")}</Button>
            <Button onClick={() => onOpenWorkspace?.("settings")}>{L("generated.configureVectorStorage")}</Button>
          </Space>
        </section>
      );
    }
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">RAG</p>
          <h3>{L("generated.sourcesAreReadyRebuildTheIndex")}</h3>
          <p>{L("generated.afterIndexingSupervisorWebAssetAgentAndHostAgentCanRetrieveRelevant")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onReindex}>
            {L("generated.rebuildIndex")}
          </Button>
        </Space>
      </section>
    );
  }

  if (!hitCount) {
    return (
      <section className="panel span-12 task-next-step-card">
        <div>
          <p className="eyebrow">{L("generated.currentTaskContext")}</p>
          <h3>{L("generated.retrieveCitationsForTheCurrentTask")}</h3>
          <p>{L("generated.letTheKnowledgeGatewayExtractConciseCitationsFromTheCurrentTaskState")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onSearchCurrentContext}>
            {L("generated.retrieveForCurrentTask")}
          </Button>
          <Button onClick={() => onOpenWorkspace?.("cockpit")}>{L("generated.backToAgent")}</Button>
        </Space>
      </section>
    );
  }

  return (
    <section className="panel span-12 task-next-step-card active">
      <div>
        <p className="eyebrow">{L("generated.contextReady")}</p>
        <h3>{L("generated.knowledgeIsReadyForTheCurrentTask")}</h3>
        <p>{L("generated.hitsEnterAgentContextAsSourcedCitationsAndSummariesRawDetailsStay")}</p>
      </div>
      <Space wrap>
        <Button type="primary" onClick={() => onOpenWorkspace?.("cockpit")}>{L("generated.continueInAgent")}</Button>
        <Button onClick={() => onOpenWorkspace?.("skills")}>{L("generated.reviewSkills")}</Button>
      </Space>
    </section>
  );
}

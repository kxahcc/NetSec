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
  L: (zh: string, en: string) => string;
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
        title={L("知识库与联网引用", "Knowledge base and network citations")}
        description={L(
          "Knowledge 默认连接到 Agent 上下文；这里用于手动检索、网页获取、导入、索引、版本和回滚。",
          "Knowledge is connected to Agent context by default. Use this page for retrieval, webpage fetch, imports, indexing, versions and rollback.",
        )}
        metrics={[
          { label: L("来源", "Sources"), value: String(sourceCount) },
          { label: L("检索命中", "Hits"), value: String(hitCount) },
          { label: L("索引运行", "Index runs"), value: String(indexRunCount) },
          { label: L("联网结果", "Network results"), value: String(onlineResultCount) },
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
          gatewayProps.runAction(() => gatewayProps.searchKnowledge(true), L("当前任务上下文检索失败", "Current task context retrieval failed"))
        }
        onReindex={() => catalogProps.runAction(catalogProps.reindexKnowledge, L("重建索引失败", "Reindex failed"))}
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
  L: (zh: string, en: string) => string;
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
          <h3>{L("先准备可检索知识", "Prepare searchable knowledge first")}</h3>
          <p>{L("导入项目文档、工具手册或抓取网页后，Agent 才能在任务中引用这些上下文。", "Import project docs, tool notes or fetch webpages so Agents can cite them during tasks.")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={() => onOpenWorkspace?.("settings")}>
            {L("检查 Knowledge 配置", "Check Knowledge settings")}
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
            <h3>{L("文件检索可用，生产向量索引尚未连接", "File retrieval is available; the production vector index is not connected")}</h3>
            <p>{L("当前仍可使用内置文件检索。迁移到 Kali 后，建议在设置中连接 PostgreSQL/pgvector 和嵌入模型，再建立可持久化的混合检索索引。", "Built-in file retrieval remains available. On Kali, connect PostgreSQL/pgvector and an embedding model for a persistent hybrid index.")}</p>
          </div>
          <Space wrap>
            <Button type="primary" onClick={onSearchCurrentContext}>{L("先检索当前任务", "Retrieve for this task")}</Button>
            <Button onClick={() => onOpenWorkspace?.("settings")}>{L("配置向量存储", "Configure vector storage")}</Button>
          </Space>
        </section>
      );
    }
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">RAG</p>
          <h3>{L("知识源已准备，建议重建索引", "Sources are ready; rebuild the index")}</h3>
          <p>{L("重建索引后，Supervisor、Web Asset Agent 和 Host Agent 可以按任务目标检索相关知识。", "After indexing, Supervisor, Web Asset Agent and Host Agent can retrieve relevant knowledge for the task.")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onReindex}>
            {L("重建索引", "Rebuild index")}
          </Button>
        </Space>
      </section>
    );
  }

  if (!hitCount) {
    return (
      <section className="panel span-12 task-next-step-card">
        <div>
          <p className="eyebrow">{L("当前任务上下文", "Current task context")}</p>
          <h3>{L("为当前任务检索引用", "Retrieve citations for the current task")}</h3>
          <p>{L("让 Knowledge Gateway 根据当前任务状态提取可给 LLM 使用的精简引用，而不是把长文档塞进上下文。", "Let the Knowledge Gateway extract concise citations from the current task state instead of pushing long documents into context.")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onSearchCurrentContext}>
            {L("结合当前任务检索", "Retrieve for current task")}
          </Button>
          <Button onClick={() => onOpenWorkspace?.("cockpit")}>{L("回到 Agent", "Back to Agent")}</Button>
        </Space>
      </section>
    );
  }

  return (
    <section className="panel span-12 task-next-step-card active">
      <div>
        <p className="eyebrow">{L("可用上下文", "Context ready")}</p>
        <h3>{L("Knowledge 已可被当前任务引用", "Knowledge is ready for the current task")}</h3>
        <p>{L("检索命中会以来源引用和摘要形式进入 Agent 上下文；原文细节按需再展开。", "Hits enter Agent context as sourced citations and summaries; raw details stay available on demand.")}</p>
      </div>
      <Space wrap>
        <Button type="primary" onClick={() => onOpenWorkspace?.("cockpit")}>{L("回到 Agent 继续任务", "Continue in Agent")}</Button>
        <Button onClick={() => onOpenWorkspace?.("skills")}>{L("查看 Skills 复用", "Review Skills")}</Button>
      </Space>
    </section>
  );
}

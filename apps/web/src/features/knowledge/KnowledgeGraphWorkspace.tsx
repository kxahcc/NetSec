import { ReloadOutlined } from "@ant-design/icons";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Alert, Button, Descriptions, Empty, Select, Space, Tabs, Tag } from "antd";
import cytoscape from "cytoscape";
import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { netsecQueryKeys } from "../../product/query-keys";
import type { KnowledgeDocumentListResponse, KnowledgeGraphViewResponse } from "../../types";
import { KnowledgeGraphCandidateReview } from "./KnowledgeGraphCandidateReview";

export function KnowledgeGraphWorkspace() {
  const DOCUMENT_PAGE_SIZE = 50;
  const { t } = useI18n();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const graphRef = useRef<cytoscape.Core | null>(null);
  const [sourceId, setSourceId] = useState("");
  const [selectedNodeId, setSelectedNodeId] = useState("");
  const graphQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeGraph(sourceId),
    queryFn: () => api.knowledgeGraph(sourceId || undefined) as Promise<KnowledgeGraphViewResponse>,
  });
  const documentsQuery = useInfiniteQuery({
    queryKey: [...netsecQueryKeys.global.knowledgeDocuments, "paged"],
    queryFn: ({ pageParam }) =>
      api.knowledgeDocuments({
        limit: DOCUMENT_PAGE_SIZE,
        offset: pageParam,
      }) as Promise<KnowledgeDocumentListResponse>,
    initialPageParam: 0,
    getNextPageParam: (lastPage, allPages) =>
      lastPage.documents.length === DOCUMENT_PAGE_SIZE
        ? allPages.length * DOCUMENT_PAGE_SIZE
        : undefined,
  });
  const visibleDocuments = useMemo(() => {
    const pages = documentsQuery.data?.pages || [];
    const seen = new Set<string>();
    return pages.flatMap((page) => page.documents).filter((document) => {
      if (seen.has(document.source_id)) return false;
      seen.add(document.source_id);
      return true;
    });
  }, [documentsQuery.data?.pages]);
  const selectedNode = graphQuery.data?.nodes.find((node) => node.node_id === selectedNodeId);
  const nodeOptions = useMemo(
    () =>
      (graphQuery.data?.nodes || [])
        .map((node) => ({
          value: node.node_id,
          label: node.name,
          searchText: `${node.name} ${node.node_type} ${node.aliases.join(" ")}`,
        }))
        .sort((left, right) => left.label.localeCompare(right.label)),
    [graphQuery.data?.nodes],
  );
  const elements = useMemo(
    () => [
      ...(graphQuery.data?.nodes || []).map((node) => ({
        data: {
          id: node.node_id,
          label: node.name,
          nodeType: node.node_type,
          sourceCount: node.source_count,
        },
      })),
      ...(graphQuery.data?.edges || []).map((edge) => ({
        data: {
          id: edge.edge_id,
          source: edge.source_node_id,
          target: edge.target_node_id,
          label: edge.predicate,
          confidence: edge.confidence,
        },
      })),
    ],
    [graphQuery.data],
  );

  useEffect(() => {
    if (!containerRef.current) return;
    graphRef.current?.destroy();
    const graph = cytoscape({
      container: containerRef.current,
      elements,
      minZoom: 0.25,
      maxZoom: 2.2,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "#1677ff",
            "border-color": "#ffffff",
            "border-width": 2,
            color: "#172033",
            label: "data(label)",
            "font-size": 10,
            "text-background-color": "#ffffff",
            "text-background-opacity": 0.88,
            "text-background-padding": "3px",
            "text-margin-y": 8,
            "text-valign": "bottom",
            width: "mapData(sourceCount, 0, 8, 24, 42)",
            height: "mapData(sourceCount, 0, 8, 24, 42)",
          },
        },
        { selector: 'node[nodeType = "knowledge_source"]', style: { "background-color": "#722ed1", shape: "round-rectangle" } },
        { selector: 'node[nodeType = "technology"]', style: { "background-color": "#13a8a8" } },
        { selector: 'node[nodeType = "service"]', style: { "background-color": "#52c41a" } },
        { selector: 'node[nodeType = "vulnerability_family"]', style: { "background-color": "#fa8c16" } },
        { selector: 'node[nodeType = "tool"]', style: { "background-color": "#eb2f96" } },
        {
          selector: "edge",
          style: {
            width: "mapData(confidence, 0, 1, 1, 3)",
            "line-color": "#a8b2c2",
            "target-arrow-color": "#a8b2c2",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            "font-size": 8,
            color: "#667085",
            "text-rotation": "autorotate",
            "text-background-color": "#ffffff",
            "text-background-opacity": 0.82,
            "text-background-padding": "2px",
          },
        },
        { selector: ":selected", style: { "border-color": "#111827", "border-width": 3, "line-color": "#111827" } },
      ],
      layout: {
        name: "cose",
        animate: false,
        fit: true,
        padding: 40,
        nodeRepulsion: () => 9000,
        idealEdgeLength: () => 110,
      },
    });
    graph.on("tap", "node", (event) => setSelectedNodeId(event.target.id()));
    graphRef.current = graph;
    const observer = new ResizeObserver(() => {
      graph.resize();
      graph.fit(undefined, 32);
    });
    observer.observe(containerRef.current);
    return () => {
      observer.disconnect();
      graph.destroy();
      graphRef.current = null;
    };
  }, [elements]);

  return (
    <section className="panel span-12 knowledge-graph-workspace">
      <div className="product-toolbar">
        <div>
          <p className="eyebrow">{t("knowledge.graph.eyebrow")}</p>
          <h2>{t("knowledge.graph.title")}</h2>
        </div>
        <Space wrap>
          <Select
            allowClear
            showSearch
            value={sourceId || undefined}
            placeholder={t("knowledge.graph.allSources")}
            optionFilterProp="label"
            onChange={(value) => {
              setSourceId(value || "");
              setSelectedNodeId("");
            }}
            options={visibleDocuments.map((document) => ({ value: document.source_id, label: document.title }))}
            style={{ minWidth: 220 }}
          />
          {documentsQuery.hasNextPage ? (
            <Button
              size="small"
              loading={documentsQuery.isFetchingNextPage}
              disabled={documentsQuery.isFetchingNextPage}
              onClick={() => void documentsQuery.fetchNextPage()}
            >
              {t("common.loadMore")}
            </Button>
          ) : null}
          <Button icon={<ReloadOutlined />} loading={graphQuery.isFetching} onClick={() => void graphQuery.refetch()}>
            {t("common.refresh")}
          </Button>
        </Space>
      </div>
      <Tabs
        items={[
          {
            key: "graph",
            label: t("knowledge.graph.viewTab"),
            children: (
              <>
                {graphQuery.isError ? (
                  <Alert type="error" showIcon title={t("knowledge.graph.loadFailed")} description={String(graphQuery.error)} />
                ) : null}
                <div className="knowledge-graph-layout">
                  <div className="knowledge-graph-canvas" ref={containerRef}>
                    {!graphQuery.isLoading && !elements.length ? <Empty description={t("knowledge.graph.empty")} /> : null}
                  </div>
                  <aside className="knowledge-graph-inspector">
                    <Select
                      allowClear
                      showSearch
                      value={selectedNodeId || undefined}
                      placeholder={t("knowledge.graph.selectNode")}
                      optionFilterProp="searchText"
                      options={nodeOptions}
                      style={{ width: "100%", marginBottom: 16 }}
                      onChange={(nodeId) => {
                        setSelectedNodeId(nodeId || "");
                        const graph = graphRef.current;
                        if (!graph) return;
                        graph.elements().unselect();
                        if (!nodeId) return;
                        const node = graph.$id(nodeId);
                        node.select();
                        graph.animate({ center: { eles: node }, duration: 180 });
                      }}
                    />
                    {selectedNode ? (
                      <>
                        <Space wrap>
                          <strong>{selectedNode.name}</strong>
                          <Tag>{knowledgeNodeTypeLabel(selectedNode.node_type, t)}</Tag>
                        </Space>
                        <Descriptions column={1} size="small">
                          <Descriptions.Item label={t("knowledge.graph.sources")}>{selectedNode.source_count}</Descriptions.Item>
                          <Descriptions.Item label={t("knowledge.graph.aliases")}>
                            {selectedNode.aliases.join(", ") || "-"}
                          </Descriptions.Item>
                          <Descriptions.Item label="ID">{selectedNode.node_id}</Descriptions.Item>
                        </Descriptions>
                      </>
                    ) : (
                      <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t("knowledge.graph.selectNode")} />
                    )}
                  </aside>
                </div>
                {graphQuery.data?.truncated ? <Alert type="info" showIcon title={t("knowledge.graph.truncated")} /> : null}
              </>
            ),
          },
          {
            key: "candidates",
            label: t("knowledge.graphCandidates.tab"),
            children: <KnowledgeGraphCandidateReview sourceId={sourceId || undefined} />,
          },
        ]}
      />
    </section>
  );
}

function knowledgeNodeTypeLabel(value: string | null | undefined, t: (key: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    knowledge_source: "knowledge.graph.nodeType.knowledgeSource",
    technology: "knowledge.graph.nodeType.technology",
    service: "knowledge.graph.nodeType.service",
    vulnerability_family: "knowledge.graph.nodeType.vulnerabilityFamily",
    tool: "knowledge.graph.nodeType.tool",
  };
  return labels[normalized] ? t(labels[normalized]) : normalized.replace(/_/g, " ") || t("knowledge.graph.nodeType.unknown");
}

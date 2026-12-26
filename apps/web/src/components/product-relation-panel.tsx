import { Button, Descriptions, Empty, Table, Tabs, Tag, Typography } from "antd";
import cytoscape from "cytoscape";
import { useEffect, useMemo, useRef } from "react";

import {
  runtimeV3AssetTypeLabel,
  runtimeV3CapabilityLabel,
} from "./runtime-v3-format";
import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import { observedText } from "../product/observed-value";
import type { ProjectRelationRecord } from "../types/product-v3";

const { Text } = Typography;

function relationLabel(L: (key: string) => string, relationType: string): string {
  const key = `r4.relation.${relationType}`;
  const translated = L(key);
  return translated === key ? relationType : translated;
}

const GRAPH_NODE_TYPES = [
  { type: "domain", color: "#0891b2", shape: "ellipse" },
  { type: "ip", color: "#7c3aed", shape: "hexagon" },
  { type: "service", color: "#16a34a", shape: "round-rectangle" },
  { type: "certificate", color: "#d97706", shape: "diamond" },
  { type: "url", color: "#2563eb", shape: "round-rectangle" },
  { type: "api_endpoint", color: "#db2777", shape: "rectangle" },
  { type: "network_address", color: "#475569", shape: "hexagon" },
  { type: "cloud_scope", color: "#0f766e", shape: "round-pentagon" },
  { type: "cloud_identity", color: "#7c3aed", shape: "ellipse" },
  { type: "cloud_policy", color: "#b45309", shape: "diamond" },
  { type: "cloud_resource", color: "#0369a1", shape: "round-rectangle" },
  { type: "network_exposure", color: "#dc2626", shape: "octagon" },
  { type: "package", color: "#15803d", shape: "round-rectangle" },
  { type: "supply_manifest", color: "#65a30d", shape: "rectangle" },
  { type: "sbom_document", color: "#4d7c0f", shape: "rectangle" },
  { type: "build_artifact", color: "#9333ea", shape: "tag" },
  { type: "build_material", color: "#6d28d9", shape: "round-rectangle" },
  { type: "builder", color: "#a855f7", shape: "ellipse" },
  { type: "advisory", color: "#be123c", shape: "octagon" },
  { type: "vulnerability", color: "#e11d48", shape: "diamond" },
  { type: "source_repository", color: "#1d4ed8", shape: "round-pentagon" },
  { type: "source_file", color: "#2563eb", shape: "rectangle" },
  { type: "source_module", color: "#0284c7", shape: "round-rectangle" },
  { type: "source_symbol", color: "#0891b2", shape: "ellipse" },
  { type: "build_manifest", color: "#4f46e5", shape: "rectangle" },
  { type: "build_project", color: "#4338ca", shape: "round-rectangle" },
  { type: "build_command", color: "#6366f1", shape: "tag" },
  { type: "test_surface", color: "#7c3aed", shape: "diamond" },
  { type: "telemetry_source", color: "#0f766e", shape: "ellipse" },
  { type: "telemetry_connector", color: "#0d9488", shape: "hexagon" },
  { type: "network_endpoint", color: "#0369a1", shape: "hexagon" },
  { type: "network_tunnel", color: "#0284c7", shape: "round-pentagon" },
  { type: "binary_artifact", color: "#7e22ce", shape: "rectangle" },
  { type: "binary_function", color: "#6d28d9", shape: "round-rectangle" },
  { type: "binary_symbol", color: "#8b5cf6", shape: "ellipse" },
  { type: "mobile_source_file", color: "#a21caf", shape: "rectangle" },
  { type: "mobile_class", color: "#c026d3", shape: "round-pentagon" },
  { type: "mobile_method", color: "#d946ef", shape: "ellipse" },
  { type: "fuzz_campaign", color: "#b91c1c", shape: "octagon" },
  { type: "fuzz_crash", color: "#dc2626", shape: "diamond" },
  { type: "callback_listener", color: "#b45309", shape: "hexagon" },
  { type: "callback_payload", color: "#d97706", shape: "tag" },
  { type: "identity", color: "#7e22ce", shape: "ellipse" },
] as const;

const GRAPH_NODE_STYLES: cytoscape.StylesheetStyle[] = GRAPH_NODE_TYPES.map((item) => ({
  selector: `node[nodeType = "${item.type}"]`,
  style: { "background-color": item.color, shape: item.shape },
}));

export function ProductRelationPanel({
  relations,
  truncated,
  total,
  onInspect,
}: {
  relations: ProjectRelationRecord[];
  truncated: boolean;
  total: number;
  onInspect: (relation: ProjectRelationRecord) => void;
}) {
  const { L } = useI18n();
  const graphRef = useRef<HTMLDivElement | null>(null);
  const graphInstanceRef = useRef<cytoscape.Core | null>(null);
  const relationsByKey = useMemo(
    () => new Map(relations.map((item) => [item.relation_key, item])),
    [relations],
  );
  const elements = useMemo(() => {
    const nodes = new Map<string, { id: string; label: string; nodeType: string; value: string }>();
    for (const relation of relations) {
      nodes.set(relation.source_asset_key, {
        id: relation.source_asset_key,
        label: `${runtimeV3AssetTypeLabel(L, relation.source_type)} · ${relation.source_value}`,
        nodeType: relation.source_type,
        value: relation.source_value,
      });
      nodes.set(relation.target_asset_key, {
        id: relation.target_asset_key,
        label: `${runtimeV3AssetTypeLabel(L, relation.target_type)} · ${relation.target_value}`,
        nodeType: relation.target_type,
        value: relation.target_value,
      });
    }
    return [
      ...[...nodes.values()].map((node) => ({ data: node })),
      ...relations.map((relation) => ({
        data: {
          id: relation.relation_key,
          source: relation.source_asset_key,
          target: relation.target_asset_key,
          label: relationLabel(L, relation.relation_type),
          availability: relation.availability,
        },
      })),
    ];
  }, [L, relations]);
  const legendTypes = useMemo(() => {
    const present = new Set(
      relations.flatMap((relation) => [relation.source_type, relation.target_type]),
    );
    return [...present]
      .map((type) => ({
        type,
        color: GRAPH_NODE_TYPES.find((item) => item.type === type)?.color || "#64748b",
      }))
      .sort((left, right) => left.type.localeCompare(right.type));
  }, [relations]);

  useEffect(() => {
    if (!graphRef.current || !relations.length) return;
    const graph = cytoscape({
      container: graphRef.current,
      elements,
      minZoom: 0.3,
      maxZoom: 2.4,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "#2563eb",
            "border-color": "#ffffff",
            "border-width": 2,
            color: "#172033",
            label: "data(label)",
            "font-size": 11,
            "text-wrap": "wrap",
            "text-max-width": "170px",
            "text-background-color": "#ffffff",
            "text-background-opacity": 0.9,
            "text-background-padding": "3px",
            "text-margin-y": 8,
            "text-valign": "bottom",
            width: "36px",
            height: "36px",
          },
        },
        ...GRAPH_NODE_STYLES,
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "#98a7bd",
            "target-arrow-color": "#98a7bd",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            "font-size": 10,
            color: "#536176",
            "text-rotation": "autorotate",
            "text-background-color": "#ffffff",
            "text-background-opacity": 0.88,
            "text-background-padding": "2px",
          },
        },
        { selector: ":selected", style: { "border-color": "#111827", "border-width": 3, "line-color": "#111827" } },
      ],
      layout: {
        name: "breadthfirst",
        animate: false,
        fit: true,
        directed: true,
        padding: 48,
        spacingFactor: 1.35,
        avoidOverlap: true,
        nodeDimensionsIncludeLabels: true,
      },
    });
    graphInstanceRef.current = graph;
    graph.on("tap", "edge", (event) => {
      const relation = relationsByKey.get(event.target.id());
      if (relation) onInspect(relation);
    });
    const observer = new ResizeObserver(() => {
      graph.resize();
      graph.fit(undefined, 28);
    });
    observer.observe(graphRef.current);
    return () => {
      observer.disconnect();
      graph.destroy();
      graphInstanceRef.current = null;
    };
  }, [elements, onInspect, relations.length, relationsByKey]);

  const fitGraph = () => {
    const graph = graphInstanceRef.current;
    if (!graph) return;
    graph.fit(undefined, 36);
  };

  if (!relations.length) {
    return (
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={(
          <div className="r4-empty-copy">
            <strong>{L("r4.assets.noRelations")}</strong>
            <Text type="secondary">{L("r4.assets.relationsHint")}</Text>
          </div>
        )}
      />
    );
  }

  return (
    <div className="r4-relation-panel">
      {truncated ? (
        <Text type="secondary">{L("r4.assets.relationsTruncated", { total: formatCount(total) })}</Text>
      ) : null}
      <Tabs
        items={[
          {
            key: "graph",
            label: L("r4.assets.graphTitle"),
            children: (
              <div className="r4-graph-surface">
                <div className="r4-graph-toolbar">
                  <div className="r4-graph-legend" aria-label={L("r4.assets.graphLegendTitle")}>
                    <span className="r4-graph-legend-label">{L("r4.assets.graphLegendTitle")}</span>
                    {legendTypes.map((item) => (
                      <span className="r4-graph-legend-item" key={item.type}>
                        <i style={{ background: item.color }} />
                        {runtimeV3AssetTypeLabel(L, item.type)}
                      </span>
                    ))}
                    <span className="r4-graph-legend-item">
                      <i className="r4-graph-legend-edge" />
                      {L("r4.assets.graphLegendEdge")}
                    </span>
                  </div>
                  <Button size="small" onClick={fitGraph}>{L("r4.assets.graphReset")}</Button>
                </div>
                <Text type="secondary" className="r4-graph-interaction-hint">
                  {L("r4.assets.graphInteractionHint")}
                </Text>
                <div ref={graphRef} className="r4-graph-canvas" aria-label={L("r4.assets.graphTitle")} />
              </div>
            ),
          },
          {
            key: "table",
            label: L("r4.assets.graphTable"),
            children: (
              <Table<ProjectRelationRecord>
                rowKey="relation_key"
                size="small"
                pagination={false}
                dataSource={relations}
                scroll={{ x: 760 }}
                columns={[
                  {
                    title: L("r4.assets.columnRelation"),
                    dataIndex: "relation_type",
                    width: 150,
                    render: (value: string) => <Tag color="blue">{relationLabel(L, value)}</Tag>,
                  },
                  {
                    title: L("r4.assets.columnSource"),
                    key: "source",
                    render: (_value, record) => (
                      <div className="r4-relation-endpoint">
                        <Tag>{runtimeV3AssetTypeLabel(L, record.source_type)}</Tag>
                        <Text>{observedText(record.source_value)}</Text>
                      </div>
                    ),
                  },
                  {
                    title: L("r4.assets.columnTarget"),
                    key: "target",
                    render: (_value, record) => (
                      <div className="r4-relation-endpoint">
                        <Tag>{runtimeV3AssetTypeLabel(L, record.target_type)}</Tag>
                        <Text>{observedText(record.target_value)}</Text>
                      </div>
                    ),
                  },
                  {
                    title: L("r4.assets.columnRuns"),
                    dataIndex: "run_ids",
                    width: 130,
                    render: (value: string[]) => formatCount(value.length),
                  },
                  {
                    title: L("r4.assets.columnEvidence"),
                    dataIndex: "evidence_ids",
                    width: 110,
                    render: (value: string[]) => formatCount(value.length),
                  },
                  {
                    title: L("r4.assets.columnActions"),
                    key: "actions",
                    width: 118,
                    render: (_value, record) => (
                      <Button size="small" type="link" onClick={() => onInspect(record)}>
                        {L("r4.assets.inspectRelation")}
                      </Button>
                    ),
                  },
                ]}
              />
            ),
          },
        ]}
      />
    </div>
  );
}

export function RelationProvenance({ relation }: { relation: ProjectRelationRecord | null }) {
  const { L } = useI18n();
  if (!relation) return null;
  return (
    <Descriptions
      size="small"
      column={1}
      bordered
      items={[
        { key: "relation", label: L("r4.assets.columnRelation"), children: relationLabel(L, relation.relation_type) },
        {
          key: "source",
          label: L("r4.assets.columnSource"),
          children: `${runtimeV3AssetTypeLabel(L, relation.source_type)} · ${relation.source_value}`,
        },
        {
          key: "target",
          label: L("r4.assets.columnTarget"),
          children: `${runtimeV3AssetTypeLabel(L, relation.target_type)} · ${relation.target_value}`,
        },
        { key: "runs", label: L("r4.assets.provenanceRunIds"), children: relation.run_ids.join(", ") || L("r3.common.notAvailable") },
        { key: "evidence", label: L("r4.assets.provenanceEvidenceIds"), children: relation.evidence_ids.join(", ") || L("r3.common.notAvailable") },
        {
          key: "capabilities",
          label: L("r4.assets.provenanceCapabilities"),
          children: relation.capabilities.length
            ? relation.capabilities.map((item) => runtimeV3CapabilityLabel(L, item)).join("、")
            : L("r3.common.notAvailable"),
        },
      ]}
    />
  );
}

import { Descriptions, Empty, Table, Tabs, Tag, Typography } from "antd";
import cytoscape from "cytoscape";
import { useEffect, useMemo, useRef } from "react";

import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import type { ProjectRelationRecord } from "../types/product-v3";

const { Text } = Typography;

function relationLabel(L: (key: string) => string, relationType: string): string {
  const key = `r4.relation.${relationType}`;
  const translated = L(key);
  return translated === key ? relationType : translated;
}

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
  const relationsByKey = useMemo(
    () => new Map(relations.map((item) => [item.relation_key, item])),
    [relations],
  );
  const elements = useMemo(() => {
    const nodes = new Map<string, { id: string; label: string; nodeType: string; value: string }>();
    for (const relation of relations) {
      nodes.set(relation.source_asset_key, {
        id: relation.source_asset_key,
        label: `${relation.source_type}: ${relation.source_value}`,
        nodeType: relation.source_type,
        value: relation.source_value,
      });
      nodes.set(relation.target_asset_key, {
        id: relation.target_asset_key,
        label: `${relation.target_type}: ${relation.target_value}`,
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
            "font-size": 10,
            "text-wrap": "wrap",
            "text-max-width": "140px",
            "text-background-color": "#ffffff",
            "text-background-opacity": 0.9,
            "text-background-padding": "3px",
            "text-margin-y": 8,
            "text-valign": "bottom",
            width: "28px",
            height: "28px",
          },
        },
        { selector: 'node[nodeType = "domain"]', style: { "background-color": "#13a8a8" } },
        { selector: 'node[nodeType = "ip"]', style: { "background-color": "#722ed1" } },
        { selector: 'node[nodeType = "service"]', style: { "background-color": "#52c41a", shape: "round-rectangle" } },
        { selector: 'node[nodeType = "certificate"]', style: { "background-color": "#fa8c16", shape: "diamond" } },
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "#98a7bd",
            "target-arrow-color": "#98a7bd",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            "font-size": 9,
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
        name: "cose",
        animate: false,
        fit: true,
        padding: 36,
        nodeRepulsion: () => 9000,
        idealEdgeLength: () => 120,
      },
    });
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
    };
  }, [elements, onInspect, relations.length, relationsByKey]);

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
            children: <div ref={graphRef} className="r4-graph-canvas" aria-label={L("r4.assets.graphTitle")} />,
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
                    render: (_value, record) => `${record.source_type}: ${record.source_value}`,
                  },
                  {
                    title: L("r4.assets.columnTarget"),
                    key: "target",
                    render: (_value, record) => `${record.target_type}: ${record.target_value}`,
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
        { key: "source", label: L("r4.assets.columnSource"), children: `${relation.source_type}: ${relation.source_value}` },
        { key: "target", label: L("r4.assets.columnTarget"), children: `${relation.target_type}: ${relation.target_value}` },
        { key: "runs", label: L("r4.assets.provenanceRunIds"), children: relation.run_ids.join(", ") || L("r3.common.notAvailable") },
        { key: "evidence", label: L("r4.assets.provenanceEvidenceIds"), children: relation.evidence_ids.join(", ") || L("r3.common.notAvailable") },
        { key: "capabilities", label: L("r4.assets.provenanceCapabilities"), children: relation.capabilities.join(", ") || L("r3.common.notAvailable") },
      ]}
    />
  );
}

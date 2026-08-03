import { useMemo } from "react";

import { useI18n } from "./i18n";
import type { AssetGraphEdge, AssetGraphLayoutNode, AssetGraphNode, AssetGraphResponse, FlowStateResponse } from "./types";

function shortLabel(value: string, maxLength = 30): string {
  return value.length > maxLength ? `${value.slice(0, maxLength - 1)}…` : value;
}

function statusTone(status?: string | null): string {
  if (!status) {
    return "neutral";
  }
  if (["approved", "done", "active", "ready", "succeeded"].includes(status)) {
    return "ok";
  }
  if (["candidate", "prepared", "running", "blocked"].includes(status)) {
    return "warn";
  }
  if (["rejected", "failed", "cancelled"].includes(status)) {
    return "danger";
  }
  return "neutral";
}

function graphStatusLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    candidate: "generated.pendingReview",
    prepared: "generated.prepared.a07fc1e8",
    approved: "generated.approved.21391060",
    active: "generated.active.93812b94",
    ready: "generated.ready",
    running: "generated.running",
    blocked: "generated.blocked",
    rejected: "generated.rejected.0065a32a",
    failed: "generated.failed",
    cancelled: "generated.cancelled",
    succeeded: "generated.succeeded",
  };
  const label = labels[normalized];
  return label ? L(label) : String(value || "").replace(/_/g, " ");
}

function graphRelationLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    hosts_service: "generated.hostsWebService",
    resolves_to: "generated.resolvesTo",
    cname_to: "generated.cnameTo",
    redirects_to: "generated.redirectsTo",
    belongs_to_asn: "generated.belongsToAsn",
    belongs_to_domain: "generated.belongsToDomain",
    certificate_names: "generated.certificateNames",
  };
  const label = labels[normalized];
  return label ? L(label) : String(value || L("generated.relation")).replace(/_/g, " ");
}

function nodeKind(node: AssetGraphNode): AssetGraphLayoutNode["kind"] {
  if (node.node_type === "web_service") {
    return "service";
  }
  if (node.node_type === "external_ref") {
    return "external";
  }
  if (node.status) {
    return "asset";
  }
  return "other";
}

function distribute(count: number, top: number, bottom: number): number[] {
  if (count <= 0) {
    return [];
  }
  if (count === 1) {
    return [Math.round((top + bottom) / 2)];
  }
  const step = (bottom - top) / Math.max(1, count - 1);
  return Array.from({ length: count }, (_, index) => Math.round(top + index * step));
}

function layoutGraph(graph: AssetGraphResponse): {
  nodes: AssetGraphLayoutNode[];
  edges: Array<AssetGraphEdge & { path: string; opacity: number }>;
} {
  const canvasTop = 78;
  const canvasBottom = 468;
  const assetNodes = graph.nodes.filter(
    (node) => node.node_type !== "web_service" && node.node_type !== "external_ref" && Boolean(node.status),
  );
  const serviceNodes = graph.nodes.filter((node) => node.node_type === "web_service");
  const externalNodes = graph.nodes.filter((node) => node.node_type === "external_ref");
  const fallbackNodes = graph.nodes.filter(
    (node) => node.node_type !== "web_service" && node.node_type !== "external_ref" && !node.status,
  );
  const positions = new Map<string, AssetGraphLayoutNode>();
  const placed: AssetGraphLayoutNode[] = [];

  const assignGroup = (
    nodes: AssetGraphNode[],
    x: number,
    anchor: AssetGraphLayoutNode["anchor"],
    yValues: number[],
  ) => {
    nodes.forEach((node, index) => {
      const positioned: AssetGraphLayoutNode = {
        ...node,
        x,
        y: yValues[index] ?? yValues[yValues.length - 1] ?? 260,
        anchor,
        kind: nodeKind(node),
      };
      positions.set(node.node_id, positioned);
      placed.push(positioned);
    });
  };

  assignGroup(assetNodes, 172, "left", distribute(assetNodes.length, canvasTop, canvasBottom));
  assignGroup(serviceNodes, 828, "right", distribute(serviceNodes.length, canvasTop, canvasBottom));
  assignGroup(externalNodes, 500, "center", distribute(externalNodes.length, 500, 534));
  assignGroup(
    fallbackNodes,
    500,
    "center",
    distribute(fallbackNodes.length, 252, 388),
  );

  const renderedEdges = graph.edges.map((edge) => {
    const source = positions.get(edge.source_id);
    const target = positions.get(edge.target_id);
    const sourceX = source?.x ?? 500;
    const sourceY = source?.y ?? 260;
    const targetX = target?.x ?? 500;
    const targetY = target?.y ?? 260;
    const sourceOffset = source?.anchor === "right" ? -56 : 56;
    const targetOffset = target?.anchor === "left" ? 56 : -56;
    const curve = Math.max(120, Math.abs(targetX - sourceX) * 0.42);
    const control1X = sourceX + (sourceX <= targetX ? curve : -curve);
    const control2X = targetX - (sourceX <= targetX ? curve : -curve);
    return {
      ...edge,
      opacity: Math.min(0.95, 0.32 + edge.confidence * 0.63),
      path: `M ${sourceX + sourceOffset} ${sourceY} C ${control1X} ${sourceY}, ${control2X} ${targetY}, ${targetX + targetOffset} ${targetY}`,
    };
  });

  return { nodes: placed, edges: renderedEdges };
}

function GraphNodePill({
  node,
  selected,
  onClick,
}: {
  node: AssetGraphLayoutNode;
  selected: boolean;
  onClick?: () => void;
}) {
  const { locale, L } = useI18n();
  const nodeStatus = graphStatusLabel(node.status, L);
  const title = `${node.label}${node.status ? ` · ${nodeStatus}` : ""}`;
  const tone = statusTone(node.status);
  const className = ["graph-node", node.kind, selected ? "selected" : "", tone].filter(Boolean).join(" ");

  if (node.kind === "service") {
    return (
      <g className={className} transform={`translate(${node.x}, ${node.y})`} onClick={onClick}>
        <title>{title}</title>
        <rect x={-104} y={-24} width={208} height={48} rx={16} />
        <text className="graph-label" textAnchor="middle" y={-2}>
          {shortLabel(node.label, 28)}
        </text>
        <text className="graph-meta" textAnchor="middle" y={16}>
          {L("generated.webService")}
        </text>
      </g>
    );
  }

  if (node.kind === "external") {
    return (
      <g className={className} transform={`translate(${node.x}, ${node.y})`}>
        <title>{title}</title>
        <rect x={-102} y={-20} width={204} height={40} rx={14} />
        <text className="graph-label graph-label-center" textAnchor="middle" y={5}>
          {shortLabel(node.label, 30)}
        </text>
      </g>
    );
  }

  return (
    <g className={className} transform={`translate(${node.x}, ${node.y})`} onClick={onClick}>
      <title>{title}</title>
      <circle r={34} />
      <text className="graph-label graph-label-center" textAnchor="middle" y={4}>
        {shortLabel(node.label, 24)}
      </text>
      {node.status && (
        <text className="graph-meta graph-node-status" textAnchor="middle" y={52}>
          {nodeStatus}
        </text>
      )}
    </g>
  );
}

export function AssetGraphViz({
  graph,
  selectedAssetIds,
  onToggleAsset,
}: {
  graph: AssetGraphResponse | null;
  selectedAssetIds: string[];
  onToggleAsset: (assetId: string) => void;
}) {
  const { locale, L } = useI18n();
  const layout = useMemo(() => (graph ? layoutGraph(graph) : null), [graph]);

  if (!graph || !layout) {
    return <p className="empty">{L("generated.runWebSurfaceProbeAfterAssetApprovalToPopulateTheAssetGraph")}</p>;
  }

  return (
    <div className="graph-shell">
      <div className="graph-legend">
        <span className="graph-chip asset">{L("generated.asset.d5b7f565")}</span>
        <span className="graph-chip service">{L("generated.webService")}</span>
        <span className="graph-chip external">{L("generated.externalRef")}</span>
        <span className="graph-chip selected">{L("generated.selected.efd4ebc5")}</span>
      </div>
      <svg className="graph-canvas" viewBox="0 0 1000 560" role="img" aria-label={L("generated.assetRelationGraph")}>
        <defs>
          <marker id="graph-arrow" markerWidth="10" markerHeight="10" refX="8" refY="5" orient="auto">
            <path d="M 0 0 L 10 5 L 0 10 z" />
          </marker>
        </defs>
        {layout.edges.map((edge) => (
          <g key={edge.edge_id} className="graph-edge" opacity={edge.opacity}>
            <path d={edge.path} markerEnd="url(#graph-arrow)" />
            <title>{`${graphRelationLabel(edge.relation_type, L)} · ${L("generated.confidence")} ${edge.confidence.toFixed(2)}`}</title>
          </g>
        ))}
        {layout.nodes.map((node) => (
          <GraphNodePill
            key={node.node_id}
            node={node}
            selected={selectedAssetIds.includes(node.node_id)}
            onClick={node.kind === "asset" ? () => onToggleAsset(node.node_id) : undefined}
          />
        ))}
      </svg>
      <div className="graph-footer">
        <span>{graph.nodes.length} {L("generated.nodes")}</span>
        <span>{graph.edges.length} {L("generated.relations")}</span>
        <span>{L("generated.selectedAssetS", { value1: selectedAssetIds.length })}</span>
      </div>
    </div>
  );
}

export function FlowRibbon({ flowState }: { flowState: FlowStateResponse | null }) {
  if (!flowState) {
    return null;
  }
  const completedCount = flowState.steps.filter((step) => step.status === "done").length;
  const activeCount = flowState.steps.filter((step) => step.status === "active").length;

  return (
    <div className="flow-ribbon">
      <div className="flow-ribbon-head">
        <div>
          <span className="flow-phase">{flowState.current_phase}</span>
          <p>{flowState.ready_for_handoff ? "Stage 2 handoff is ready for approval." : "Stage 1 evidence is still building."}</p>
        </div>
        <div className="flow-progress">
          <strong>
            {completedCount}/{flowState.steps.length}
          </strong>
          <span>done</span>
        </div>
      </div>
      <div className="flow-track">
        {flowState.steps.map((step, index) => (
          <div key={step.step_id} className={`flow-step ${step.status}`}>
            <span className="flow-index">{index + 1}</span>
            <strong>{step.title}</strong>
            <small>{step.action_label || step.detail}</small>
          </div>
        ))}
      </div>
      {activeCount > 0 && <div className="flow-active-note">{activeCount} step(s) currently active.</div>}
    </div>
  );
}

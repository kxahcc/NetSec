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

type GraphBand = "root" | "subdomain" | "ip" | "service" | "external" | "other";

function graphBand(node: AssetGraphNode): GraphBand {
  if (node.node_type === "root_domain") {
    return "root";
  }
  if (node.node_type === "subdomain") {
    return "subdomain";
  }
  if (node.node_type === "ip") {
    return "ip";
  }
  if (node.node_type === "web_service") {
    return "service";
  }
  if (node.node_type === "external_ref") {
    return "external";
  }
  return "other";
}

const GRID_COLUMNS = 8;
const GRID_X_START = 72;
const GRID_X_STEP = 138;
const GRID_Y_STEP = 54;
const ROOT_Y = 76;

function placeGrid(
  nodes: AssetGraphNode[],
  startY: number,
  kind: AssetGraphLayoutNode["kind"],
): { positions: Map<string, AssetGraphLayoutNode>; placed: AssetGraphLayoutNode[]; bottom: number } {
  const positions = new Map<string, AssetGraphLayoutNode>();
  const placed: AssetGraphLayoutNode[] = [];
  nodes.forEach((node, index) => {
    const col = index % GRID_COLUMNS;
    const row = Math.floor(index / GRID_COLUMNS);
    const positioned: AssetGraphLayoutNode = {
      ...node,
      x: GRID_X_START + col * GRID_X_STEP,
      y: startY + row * GRID_Y_STEP,
      anchor: "center",
      kind,
    };
    positions.set(node.node_id, positioned);
    placed.push(positioned);
  });
  const rows = Math.max(1, Math.ceil(nodes.length / GRID_COLUMNS));
  return { positions, placed, bottom: startY + rows * GRID_Y_STEP };
}

function layoutGraph(graph: AssetGraphResponse): {
  nodes: AssetGraphLayoutNode[];
  edges: Array<AssetGraphEdge & { path: string; opacity: number }>;
  height: number;
} {
  const positions = new Map<string, AssetGraphLayoutNode>();
  const placed: AssetGraphLayoutNode[] = [];
  const byId = new Map(graph.nodes.map((node) => [node.node_id, node]));
  const parents = new Map<string, string>();
  const ipSources = new Map<string, string[]>();
  const serviceHosts = new Map<string, string[]>();

  for (const edge of graph.edges) {
    if (edge.relation_type === "belongs_to_domain") {
      parents.set(edge.source_id, edge.target_id);
    }
    if (edge.relation_type === "resolves_to" && byId.get(edge.target_id)?.node_type === "ip") {
      ipSources.set(edge.target_id, [...(ipSources.get(edge.target_id) || []), edge.source_id]);
    }
    if (edge.relation_type === "hosts_service") {
      serviceHosts.set(edge.target_id, [...(serviceHosts.get(edge.target_id) || []), edge.source_id]);
    }
  }

  const roots = graph.nodes.filter((node) => graphBand(node) === "root");
  roots.forEach((node, index) => {
    const positioned: AssetGraphLayoutNode = {
      ...node,
      x: Math.round(500 + (index - (roots.length - 1) / 2) * 240),
      y: ROOT_Y,
      anchor: "center",
      kind: "asset",
    };
    positions.set(node.node_id, positioned);
    placed.push(positioned);
  });

  const subdomains = graph.nodes.filter((node) => graphBand(node) === "subdomain").slice();
  // Keep children of the same parent adjacent so the grid reads as topology.
  subdomains.sort((a, b) => {
    const pa = parents.get(a.node_id) || "";
    const pb = parents.get(b.node_id) || "";
    return pa === pb ? a.label.localeCompare(b.label) : pa.localeCompare(pb);
  });
  const subGrid = placeGrid(subdomains, ROOT_Y + 86, "asset");
  subGrid.positions.forEach((node, id) => positions.set(id, node));
  placed.push(...subGrid.placed);

  const sourceX = (nodeId: string, fallback: number): number => {
    const firstSource = (ipSources.get(nodeId) || serviceHosts.get(nodeId) || [])[0];
    return firstSource ? positions.get(firstSource)?.x ?? fallback : fallback;
  };
  const ips = graph.nodes.filter((node) => graphBand(node) === "ip").slice();
  ips.sort((a, b) => sourceX(a.node_id, 0) - sourceX(b.node_id, 0) || a.label.localeCompare(b.label));
  const ipGrid = placeGrid(ips, subGrid.bottom + 48, "asset");
  ipGrid.positions.forEach((node, id) => positions.set(id, node));
  placed.push(...ipGrid.placed);

  const services = graph.nodes.filter((node) => graphBand(node) === "service").slice();
  services.sort((a, b) => sourceX(a.node_id, 0) - sourceX(b.node_id, 0) || a.label.localeCompare(b.label));
  const serviceGrid = placeGrid(services, ipGrid.bottom + 48, "service");
  serviceGrid.positions.forEach((node, id) => positions.set(id, node));
  placed.push(...serviceGrid.placed);

  const externals = graph.nodes.filter((node) => graphBand(node) === "external").slice();
  externals.sort((a, b) => a.label.localeCompare(b.label));
  const externalGrid = placeGrid(externals, serviceGrid.bottom + 54, "external");
  externalGrid.positions.forEach((node, id) => positions.set(id, node));
  placed.push(...externalGrid.placed);

  const others = graph.nodes.filter((node) => graphBand(node) === "other").slice();
  others.sort((a, b) => a.label.localeCompare(b.label));
  const otherGrid = placeGrid(others, externalGrid.bottom + 54, "asset");
  otherGrid.positions.forEach((node, id) => positions.set(id, node));
  placed.push(...otherGrid.placed);

  const renderedEdges = graph.edges.map((edge) => {
    const source = positions.get(edge.source_id);
    const target = positions.get(edge.target_id);
    const sourceX = source?.x ?? 500;
    const sourceY = source?.y ?? 260;
    const targetX = target?.x ?? 500;
    const targetY = target?.y ?? 260;
    const sourceRadius = source?.kind === "asset" || source?.kind === "service" ? 30 : 22;
    const targetRadius = target?.kind === "asset" || target?.kind === "service" ? 30 : 22;
    const startY = sourceY + sourceRadius;
    const endY = targetY - targetRadius;
    const dy = Math.max(36, Math.abs(endY - startY));
    const control1Y = startY + dy * 0.45;
    const control2Y = endY - dy * 0.45;
    return {
      ...edge,
      opacity: Math.min(0.95, 0.32 + edge.confidence * 0.63),
      path: `M ${sourceX} ${startY} C ${sourceX} ${control1Y}, ${targetX} ${control2Y}, ${targetX} ${endY}`,
    };
  });

  const height = Math.max(660, otherGrid.bottom + 60);
  return { nodes: placed, edges: renderedEdges, height };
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
  const riskFlags = Array.isArray(node.metadata?.risk_flags) ? node.metadata.risk_flags : [];
  const riskClass =
    riskFlags.length >= 3
      ? "graph-risk-dot risk-high"
      : riskFlags.length >= 1
        ? "graph-risk-dot risk-mid"
        : null;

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
      {riskClass ? <circle className={riskClass} cx={26} cy={-26} r={6} /> : null}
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
        <span className="graph-chip risk">{L("generated.risk")}</span>
      </div>
      <svg className="graph-canvas" viewBox={`0 0 1000 ${layout.height}`} role="img" aria-label={L("generated.assetRelationGraph")}>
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

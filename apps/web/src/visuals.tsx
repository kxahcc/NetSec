import { useEffect, useMemo, useRef, useState } from "react";

import { assetAttentionScore } from "./asset-risk";
import { useI18n } from "./i18n";
import type { AssetGraphEdge, AssetGraphLayoutNode, AssetGraphNode, AssetGraphResponse, FlowStateResponse } from "./types";

function shortLabel(value: string, maxLength = 30): string {
  return value.length > maxLength ? `${value.slice(0, maxLength - 1)}…` : value;
}

/**
 * `jetdirect://192.168.78.1:9100` → `192.168.78.1:9100 · jetdirect`.
 *
 * The identity string leads with the protocol the port scan guessed, which reads as if the
 * protocol were the fact.  The endpoint is the fact and the guess is an attribute.
 */
export function humanServiceLabel(value: string): string {
  const raw = String(value || "").trim();
  // The scheme can carry the port the port scan guessed ("tcp/5432://host:port"), so the
  // pattern has to allow a slash before the separator.
  const match = /^([a-z][a-z0-9+./-]*):\/\/(.+)$/i.exec(raw);
  if (!match) return raw;
  const [, scheme, endpoint] = match;
  if (/^https?$/i.test(scheme)) return endpoint;
  return `${endpoint} · ${scheme}`;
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

export function graphRelationLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    hosts_service: "generated.hostsWebService",
    resolves_to: "generated.resolvesTo",
    cname_to: "generated.cnameTo",
    redirects_to: "generated.redirectsTo",
    belongs_to_asn: "generated.belongsToAsn",
    belongs_to_domain: "generated.belongsToDomain",
    certificate_names: "generated.certificateNames",
    // The Neo4j mirror names the same relations in the upper case it stores them in; they are
    // the relationships the relationship-expansion panel lists, so they get the same words.
    asset_relation: "generated.relationAsset",
    asset_hosts_service: "generated.hostsWebService",
    asset_has_finding: "generated.relationFinding",
    asset_in_path: "generated.relationPath",
    relates_to: "generated.relationKnowledge",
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

// The grid has to fit the 1000-wide viewBox: with 8 columns of 138px the last column started at
// x=1038 and was clipped, and a 208px-wide service box in a 138px column overlapped its
// neighbour -- both visible in the last screenshot pass of the asset page.
const GRID_COLUMNS = 5;
const GRID_X_START = 100;
const GRID_X_STEP = 200;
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
  // Keep the whole row inside the viewBox whatever the number of roots.
  const rootStep = roots.length > 1 ? Math.min(240, 820 / (roots.length - 1)) : 0;
  roots.forEach((node, index) => {
    const positioned: AssetGraphLayoutNode = {
      ...node,
      x: Math.round(500 + (index - (roots.length - 1) / 2) * rootStep),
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

  return { nodes: placed, edges: renderedEdges };
}

function GraphNodePill({
  node,
  selected,
  onClick,
  onPointerDown,
}: {
  node: AssetGraphLayoutNode;
  selected: boolean;
  onClick?: () => void;
  onPointerDown?: (event: React.PointerEvent<SVGGElement>) => void;
}) {
  const { locale, L } = useI18n();
  const nodeStatus = graphStatusLabel(node.status, L);
  const title = `${node.label}${node.status ? ` · ${nodeStatus}` : ""}`;
  const tone = statusTone(node.status);
  const className = ["graph-node", node.kind, selected ? "selected" : "", tone].filter(Boolean).join(" ");
  const attentionScore = assetAttentionScore({
    risk_flags: Array.isArray(node.metadata?.risk_flags) ? (node.metadata.risk_flags as string[]) : [],
    ownership_confidence: typeof node.metadata?.ownership_confidence === "string" ? node.metadata.ownership_confidence : "",
  });
  const riskClass =
    attentionScore >= 4 ? "graph-risk-dot risk-high" : attentionScore >= 2 ? "graph-risk-dot risk-mid" : null;

  if (node.kind === "service") {
    // The service node's label is the platform's identity string ("jetdirect://192.168.78.1:9100"),
    // where the scheme is a *guess* the port scan made; the operator reads "host:port · service"
    // in the tooltip, and the node itself only carries the endpoint -- with the guessed protocol
    // appended the label was truncated inside the box ("192.168.78.1:9100 · j…").
    const serviceLabel = humanServiceLabel(node.label);
    const endpointOnly = serviceLabel.split(" · ")[0];
    return (
      <g className={className} transform={`translate(${node.x}, ${node.y})`} onClick={onClick} onPointerDown={onPointerDown}>
        <rect x={-86} y={-24} width={172} height={48} rx={16}>
          <title>{title}</title>
        </rect>
        <text className="graph-label" textAnchor="middle" y={-2}>
          {shortLabel(endpointOnly, 22)}
        </text>
        <text className="graph-meta" textAnchor="middle" y={16}>
          {L("generated.webService")}
        </text>
      </g>
    );
  }

  if (node.kind === "external") {
    return (
      <g className={className} transform={`translate(${node.x}, ${node.y})`} onPointerDown={onPointerDown}>
        <rect x={-88} y={-20} width={176} height={40} rx={14}>
          <title>{title}</title>
        </rect>
        <text className="graph-label graph-label-center" textAnchor="middle" y={5}>
          {shortLabel(node.label, 26)}
        </text>
      </g>
    );
  }

  return (
    <g className={className} transform={`translate(${node.x}, ${node.y})`} onClick={onClick} onPointerDown={onPointerDown}>
      <circle r={34}>
        <title>{title}</title>
      </circle>
      {riskClass ? <circle className={riskClass} cx={26} cy={-26} r={6} /> : null}
      <text className="graph-label graph-label-center" textAnchor="middle" y={4}>
        {shortLabel(node.label, 20)}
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
  const [showAll, setShowAll] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(120);
  const visibleGraph = useMemo(() => {
    if (!graph) {
      return null;
    }
    if (showAll || graph.nodes.length <= 220) {
      return graph;
    }
    const rank = (node: AssetGraphNode): number => {
      const flags = Array.isArray(node.metadata?.risk_flags) ? (node.metadata.risk_flags as string[]).length : 0;
      const coverage = typeof node.metadata?.web_coverage === "string" ? node.metadata.web_coverage : "";
      let score = flags * 2;
      if (coverage === "live" || coverage === "waf_blocked") {
        score += 3;
      }
      return score;
    };
    const prioritized = [...graph.nodes].sort(
      (a, b) => rank(b) - rank(a) || a.label.localeCompare(b.label),
    );
    const byId = new Map(graph.nodes.map((node) => [node.node_id, node]));
    const adjacency = new Map<string, string[]>();
    for (const edge of graph.edges) {
      const source = adjacency.get(edge.source_id) || [];
      source.push(edge.target_id);
      adjacency.set(edge.source_id, source);
      const target = adjacency.get(edge.target_id) || [];
      target.push(edge.source_id);
      adjacency.set(edge.target_id, target);
    }
    // Start from selected assets and expand their neighbors first, then fill
    // the remaining budget with the highest-risk assets.  This keeps the
    // initial render small and gives clicking a node immediate context.
    const included = new Set<string>();
    const queue: string[] = [];
    for (const assetId of selectedAssetIds) {
      if (byId.has(assetId) && !included.has(assetId)) {
        included.add(assetId);
        queue.push(assetId);
      }
    }
    while (queue.length && included.size < visibleLimit) {
      const current = queue.shift()!;
      for (const neighbor of adjacency.get(current) || []) {
        if (!included.has(neighbor)) {
          included.add(neighbor);
          queue.push(neighbor);
        }
      }
    }
    for (const node of prioritized) {
      if (included.size >= visibleLimit) {
        break;
      }
      if (!included.has(node.node_id)) {
        included.add(node.node_id);
      }
    }
    return {
      ...graph,
      nodes: graph.nodes.filter((node) => included.has(node.node_id)),
      edges: graph.edges.filter(
        (edge) => included.has(edge.source_id) && included.has(edge.target_id),
      ),
    };
  }, [graph, showAll, visibleLimit, selectedAssetIds]);
  const layout = useMemo(() => (visibleGraph ? layoutGraph(visibleGraph) : null), [visibleGraph]);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const dragRef = useRef<{ startX: number; startY: number; originX: number; originY: number; moved: boolean } | null>(null);
  const movedRef = useRef(false);
  const graphSignature = useMemo(() => {
    if (!visibleGraph) {
      return "";
    }
    return `${visibleGraph.nodes.map((node) => node.node_id).join("|")}::${visibleGraph.edges.map((edge) => edge.edge_id).join("|")}`;
  }, [visibleGraph]);
  const [viewport, setViewport] = useState({ x: 0, y: 0, k: 1 });
  const [panning, setPanning] = useState(false);
  const [nodeOffsets, setNodeOffsets] = useState<Record<string, { dx: number; dy: number }>>({});
  const dragNodeRef = useRef<{ id: string; startX: number; startY: number; nodeX: number; nodeY: number } | null>(null);

  useEffect(() => {
    setNodeOffsets({});
  }, [graphSignature]);

  const fitViewport = useMemo(() => {
    if (!layout || !layout.nodes.length) {
      return { x: 0, y: 0, k: 1 };
    }
    let minX = Number.POSITIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;
    for (const node of layout.nodes) {
      minX = Math.min(minX, node.x - 42);
      minY = Math.min(minY, node.y - 42);
      maxX = Math.max(maxX, node.x + 42);
      maxY = Math.max(maxY, node.y + 42);
    }
    const contentW = Math.max(1, maxX - minX);
    const contentH = Math.max(1, maxY - minY);
    const k = Math.max(0.16, Math.min(1, Math.min(920 / contentW, 540 / contentH)));
    const centerX = (minX + maxX) / 2;
    const centerY = (minY + maxY) / 2;
    return { x: 500 - centerX * k, y: 310 - centerY * k, k };
  }, [layout]);

  useEffect(() => {
    if (layout) {
      setViewport(fitViewport);
    }
  }, [fitViewport, layout]);

  const renderedLayout = useMemo(() => {
    if (!layout) {
      return null;
    }
    const nodes = layout.nodes.map((node) => {
      const offset = nodeOffsets[node.node_id];
      return offset ? { ...node, x: node.x + offset.dx, y: node.y + offset.dy } : node;
    });
    const byId = new Map(nodes.map((node) => [node.node_id, node]));
    const edges = layout.edges
      .map((edge) => {
        const source = byId.get(edge.source_id);
        const target = byId.get(edge.target_id);
        if (!source || !target) {
          return null;
        }
        const sourceX = source.x;
        const sourceY = source.y;
        const targetX = target.x;
        const targetY = target.y;
        const sourceRadius = source.kind === "asset" || source.kind === "service" ? 30 : 22;
        const targetRadius = target.kind === "asset" || target.kind === "service" ? 30 : 22;
        const startY = sourceY + sourceRadius;
        const endY = targetY - targetRadius;
        const dy = Math.max(36, Math.abs(endY - startY));
        const control1Y = startY + dy * 0.45;
        const control2Y = endY - dy * 0.45;
        return {
          ...edge,
          path: `M ${sourceX} ${startY} C ${sourceX} ${control1Y}, ${targetX} ${control2Y}, ${targetX} ${endY}`,
        };
      })
      .filter((edge): edge is AssetGraphEdge & { path: string; opacity: number } => edge !== null);
    return { nodes, edges };
  }, [layout, nodeOffsets]);

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) {
      return;
    }
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const rect = svg.getBoundingClientRect();
      if (!rect.width || !rect.height) {
        return;
      }
      const pointerX = ((event.clientX - rect.left) / rect.width) * 1000;
      const pointerY = ((event.clientY - rect.top) / rect.height) * 620;
      const factor = event.deltaY < 0 ? 1.18 : 1 / 1.18;
      setViewport((current) => {
        const k = Math.max(0.12, Math.min(5, current.k * factor));
        const ratio = k / current.k;
        return {
          k,
          x: pointerX - (pointerX - current.x) * ratio,
          y: pointerY - (pointerY - current.y) * ratio,
        };
      });
    };
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => svg.removeEventListener("wheel", onWheel);
  }, []);

  const handlePointerDown = (event: React.PointerEvent<SVGSVGElement>) => {
    movedRef.current = false;
    dragRef.current = {
      startX: event.clientX,
      startY: event.clientY,
      originX: viewport.x,
      originY: viewport.y,
      moved: false,
    };
    setPanning(true);
  };

  const handlePointerMove = (event: React.PointerEvent<SVGSVGElement>) => {
    const dragNode = dragNodeRef.current;
    if (dragNode) {
      const rect = svgRef.current?.getBoundingClientRect();
      const scaleX = rect?.width ? 1000 / rect.width : 1;
      const scaleY = rect?.height ? 620 / rect.height : 1;
      const dx = ((event.clientX - dragNode.startX) * scaleX) / viewport.k;
      const dy = ((event.clientY - dragNode.startY) * scaleY) / viewport.k;
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) {
        movedRef.current = true;
      }
      setNodeOffsets((current) => ({ ...current, [dragNode.id]: { dx, dy } }));
      return;
    }
    const drag = dragRef.current;
    if (!drag) {
      return;
    }
    const rect = svgRef.current?.getBoundingClientRect();
    const scaleX = rect?.width ? 1000 / rect.width : 1;
    const scaleY = rect?.height ? 620 / rect.height : 1;
    const dx = (event.clientX - drag.startX) * scaleX;
    const dy = (event.clientY - drag.startY) * scaleY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
      drag.moved = true;
      movedRef.current = true;
    }
    setViewport((current) => ({ ...current, x: drag.originX + dx, y: drag.originY + dy }));
  };

  const handlePointerUp = () => {
    dragNodeRef.current = null;
    dragRef.current = null;
    setPanning(false);
    window.setTimeout(() => {
      movedRef.current = false;
    }, 0);
  };

  const handleNodeClick = (assetId: string) => {
    if (movedRef.current) {
      return;
    }
    onToggleAsset(assetId);
  };

  const zoomBy = (factor: number) => {
    setViewport((current) => {
      const k = Math.max(0.12, Math.min(5, current.k * factor));
      return { k, x: 500 - (500 - current.x) * (k / current.k), y: 310 - (310 - current.y) * (k / current.k) };
    });
  };

  if (!graph || !layout) {
    return <p className="empty">{L("generated.runWebSurfaceProbeAfterAssetApprovalToPopulateTheAssetGraph")}</p>;
  }
  const rendered = renderedLayout ?? layout;

  return (
    <div className="graph-shell">
      <div className="graph-legend">
        <span className="graph-chip asset">{L("generated.asset.d5b7f565")}</span>
        <span className="graph-chip service">{L("generated.webService")}</span>
        <span className="graph-chip external">{L("generated.externalRef")}</span>
        <span className="graph-chip selected">{L("generated.selected.efd4ebc5")}</span>
        <span className="graph-chip risk">{L("generated.risk")}</span>
      </div>
            <div className="graph-viewport">
        <div className="graph-toolbar">
          <button type="button" title={L("generated.zoomIn")} onClick={() => zoomBy(1.25)}>+</button>
          <button type="button" title={L("generated.zoomOut")} onClick={() => zoomBy(0.8)}>−</button>
          <button type="button" title={L("generated.fitToView")} onClick={() => setViewport(fitViewport)}>{L("generated.fitToView")}</button>
          <button type="button" title={L("generated.resetView")} onClick={() => setViewport({ x: 0, y: 0, k: 1 })}>{L("generated.resetView")}</button>
          {!showAll && graph.nodes.length > 220 && visibleGraph && visibleGraph.nodes.length < graph.nodes.length ? (
            <button type="button" onClick={() => setVisibleLimit((current) => current + 120)}>
              {L("generated.graphExpandMore")}
            </button>
          ) : null}
          {graph.nodes.length > 220 ? (
            <button type="button" onClick={() => setShowAll((current) => !current)}>
              {showAll
                ? L("generated.graphFocusSubset")
                : L("generated.graphShowAll", { value1: graph.nodes.length })}
            </button>
          ) : null}
        </div>
        <svg
          ref={svgRef}
          className={`graph-canvas${panning ? " panning" : ""}`}
          viewBox="0 0 1000 620"
          role="img"
          aria-label={L("generated.assetRelationGraph")}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
        >
          <defs>
            <marker id="graph-arrow" markerWidth="10" markerHeight="10" refX="8" refY="5" orient="auto">
              <path d="M 0 0 L 10 5 L 0 10 z" />
            </marker>
          </defs>
          <g transform={`translate(${viewport.x}, ${viewport.y}) scale(${viewport.k})`}>
            <rect x={-3000} y={-3000} width={6000} height={6000} fill="transparent" />
            {rendered.edges.map((edge) => (
              <g key={edge.edge_id} className="graph-edge" opacity={edge.opacity}>
                <path d={edge.path} markerEnd="url(#graph-arrow)" />
                <title>{`${graphRelationLabel(edge.relation_type, L)} · ${L("generated.confidence")} ${edge.confidence.toFixed(2)}`}</title>
              </g>
            ))}
            {rendered.nodes.map((node) => (
              <GraphNodePill
                key={node.node_id}
                node={node}
                selected={selectedAssetIds.includes(node.node_id)}
                onClick={node.kind === "asset" ? () => handleNodeClick(node.node_id) : undefined}
                onPointerDown={(event) => {
                  event.stopPropagation();
                  dragNodeRef.current = {
                    id: node.node_id,
                    startX: event.clientX,
                    startY: event.clientY,
                    nodeX: node.x,
                    nodeY: node.y,
                  };
                  movedRef.current = false;
                }}
              />
            ))}
          </g>
        </svg>
      </div>
      <div className="graph-footer">
        <span>{graph.nodes.length} {L("generated.nodes")}</span>
        <span>{graph.edges.length} {L("generated.relations")}</span>
        {visibleGraph && visibleGraph.nodes.length !== graph.nodes.length ? (
          <span>{L("generated.graphNodesShown", { value1: visibleGraph.nodes.length, value2: graph.nodes.length })}</span>
        ) : null}
        <span>{L("generated.selectedAssetS", { value1: selectedAssetIds.length })}</span>
        <span>{L("generated.graphPanZoomHint")}</span>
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

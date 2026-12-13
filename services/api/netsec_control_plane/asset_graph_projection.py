from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse

from netsec_v2_contracts import AgentEvent, Asset, AssetRelation

from .app_models import AssetGraphEdge, AssetGraphNode, AssetGraphResponse
from .store import WebAssessmentRecord


_FILE_EXTENSION_LABELS: frozenset[str] = frozenset(
    {
        "php",
        "phtml",
        "html",
        "htm",
        "xhtml",
        "asp",
        "aspx",
        "jsp",
        "jspx",
        "do",
        "cgi",
        "js",
        "json",
        "xml",
        "txt",
        "css",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "pdf",
        "zip",
        "tar",
        "gz",
        "bak",
        "old",
        "sql",
        "yml",
        "yaml",
        "env",
        "ini",
        "conf",
        "log",
    }
)


def _build_asset_graph(
    engagement_id: str,
    *,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    events: tuple[AgentEvent, ...] = (),
) -> AssetGraphResponse:
    """Build the asset graph with one node per canonical identity.

    Design review 05: three sources used to each invent their own node id, so
    the same host:port appeared two or three times (``obs-1`` next to a service
    observation with the same URL, ``jetdirect://h:9100`` next to
    ``tcp/9100://h:9100``, a relative URL turned into a bogus absolute node).
    Nodes are now keyed by :func:`_canonical_graph_key`; the protocol name is an
    attribute rather than part of the identity, and values that cannot be
    canonicalised land in a separate ``unresolved_ref`` layer instead of
    becoming first-class assets.
    """

    nodes_by_key: dict[str, AssetGraphNode] = {}
    node_id_alias: dict[str, str] = {}
    unresolved: list[dict[str, str]] = []

    def _add_node(
        node_id: str,
        node_type: str,
        label: str,
        status: str | None,
        metadata: dict[str, Any],
        *,
        layer: str,
    ) -> None:
        if node_type == "web_service":
            # Key a service by its endpoint, not by the shape of its label: the HTTP observation
            # carries a URL ("http://h:9100/", which canonicalises as a *url* key) while the port
            # scan's guess carries "jetdirect://h:9100" (a *service* key) -- two keys, two nodes,
            # one endpoint (C.48b).
            service_host = str(metadata.get("host") or "").strip().lower()
            if service_host:
                key = f"service:{service_host}:{metadata.get('port') or 'unknown'}"
            else:
                key = _canonical_graph_key(node_type, label)
        else:
            key = _canonical_graph_key(node_type, label)
        if not key:
            unresolved.append(
                {
                    "node_id": node_id,
                    "label": label,
                    "reason": (
                        "missing_base_url"
                        if "://" in str(label)
                        else "uncanonical_value"
                    ),
                }
            )
            return
        enriched = {
            **metadata,
            "canonical_key": key,
            "layer": layer,
            "aliases": [label],
        }
        existing = nodes_by_key.get(key)
        if existing is None:
            if node_type == "web_service" and not _protocol_is_observed(label, enriched):
                # Nothing observed this endpoint over HTTP, so what the label carries is the port
                # scan's guess.  Say so in metadata instead of letting it read as an identity.
                guessed = _protocol_claim(label)
                if guessed:
                    enriched["guessed_protocol"] = guessed
            nodes_by_key[key] = AssetGraphNode(
                node_id=node_id,
                node_type=node_type,
                label=label,
                status=status,
                metadata=enriched,
            )
            node_id_alias[node_id] = node_id
            return
        merged = dict(existing.metadata)
        merged["aliases"] = list(
            dict.fromkeys([*(merged.get("aliases") or []), label])
        )
        merged["canonical_key"] = key
        for field_name in ("technologies", "evidence_ids", "risk_flags", "source_types"):
            values = list(
                dict.fromkeys(
                    [*(merged.get(field_name) or []), *(metadata.get(field_name) or [])]
                )
            )
            if values:
                merged[field_name] = values
        for field_name, value in metadata.items():
            if field_name in merged and merged[field_name] not in (None, "", [], {}):
                continue
            merged[field_name] = value
        # Two observations can describe the same endpoint with different protocol *claims*: a
        # port scan guesses ("jetdirect://host:9100") while the HTTP probe observes ("http://…").
        # The node kept whichever label arrived first, which is how one port ended up presented as
        # two identities.  An observed protocol wins the label; the guess stays as
        # an alias and is named in metadata so nothing is lost.
        label_owner = existing.label
        if _protocol_is_observed(label, enriched) and not _protocol_is_observed(
            existing.label, dict(existing.metadata)
        ):
            merged.setdefault("guessed_protocol", _protocol_claim(existing.label))
            label_owner = label
        elif _protocol_is_observed(existing.label, dict(existing.metadata)) and not _protocol_is_observed(
            label, enriched
        ):
            merged.setdefault("guessed_protocol", _protocol_claim(label))
        nodes_by_key[key] = existing.model_copy(
            update={"status": existing.status or status, "label": label_owner, "metadata": merged}
        )
        node_id_alias[node_id] = existing.node_id

    for asset in assets:
        _add_node(
            asset.asset_id,
            asset.asset_type.value,
            asset.value,
            asset.status.value,
            {
                "ownership_confidence": asset.ownership_confidence.value,
                "risk_flags": list(asset.risk_flags),
                "web_coverage": asset.web_coverage,
                "source_count": len(asset.sources),
                "source_types": sorted({source.source_type for source in asset.sources}),
                "scope_snapshot_id": asset.scope_snapshot_id,
                "approved_at": asset.approved_at.isoformat() if asset.approved_at else None,
            },
            layer="A",
        )

    edges: list[AssetGraphEdge] = []
    graph_relations: list[AssetRelation] = []
    graph_relations.extend(_passive_discovery_relations_from_events(events))
    if assessment is not None:
        for observation in assessment.web_surface.service_observations:
            _add_node(
                observation.service_id,
                "web_service",
                _web_service_label(observation.model_dump(mode="json")),
                None,
                {
                    "host": observation.host,
                    "port": observation.port,
                    "service": observation.service,
                    "scheme": observation.scheme,
                    "url": observation.url,
                    "status_code": observation.status_code,
                    "title": observation.title,
                    "technologies": list(observation.technologies),
                    "source_tool": observation.source_tool,
                    "evidence_ids": [ref.evidence_id for ref in observation.evidence_refs],
                },
                layer="B",
            )

        graph_relations.extend(assessment.relations)

    for item in unresolved:
        key = f"unresolved:{item['node_id']}"
        nodes_by_key[key] = AssetGraphNode(
            node_id=item["node_id"],
            node_type="unresolved_ref",
            label=item["label"],
            status=None,
            metadata={
                "canonical_key": key,
                "layer": "C",
                "unresolved_reason": item["reason"],
                "aliases": [item["label"]],
            },
        )

    def _resolve(node_id: str) -> str:
        return node_id_alias.get(node_id, node_id)

    for relation in _dedupe_asset_relations(
        item
        for item in graph_relations
        if getattr(item, "from_asset_id", None) and getattr(item, "to_asset_id", None)
    ):
        for node_id in (_resolve(relation.from_asset_id), _resolve(relation.to_asset_id)):
            if not any(node.node_id == node_id for node in nodes_by_key.values()):
                nodes_by_key[f"external:{node_id}"] = _external_ref_node(node_id)
    edges = _graph_edges_from_relations(graph_relations, _resolve)

    return AssetGraphResponse(
        engagement_id=engagement_id,
        nodes=tuple(
            sorted(
                nodes_by_key.values(),
                key=lambda node: (node.node_type, node.label, node.node_id),
            )
        ),
        edges=tuple(sorted(edges, key=lambda edge: (edge.relation_type, edge.source_id, edge.target_id, edge.edge_id))),
    )

def _looks_like_ip_literal(value: str) -> bool:
    """True for a bare IPv4/IPv6 literal (no scheme, no path)."""

    import ipaddress

    text = str(value or "").strip().strip("[]")
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True

def _split_host_port(value: str) -> tuple[str, int | None]:
    """Split ``host[:port]`` (IPv6 in brackets allowed) out of a value."""

    text = str(value or "").strip()
    if not text:
        return "", None
    if text.startswith("["):
        host, _, rest = text.partition("]")
        host = host.lstrip("[")
        port_text = rest.lstrip(":").split("/")[0]
    else:
        host, _, port_text = text.partition(":")
        host = host.split("/")[0]
        port_text = port_text.split("/")[0]
    port = int(port_text) if port_text.isdigit() else None
    return host.strip(), port

def _canonical_graph_key(node_type: str, value: str) -> str:
    """One canonical identity per node, shared by graph / coverage / report.

    * ``url:``   scheme + host + non-default port + path;
    * ``service:`` host:port -- the protocol name is an *attribute*, so
      ``jetdirect://h:9100`` and ``tcp/9100://h:9100`` are one node;
    * ``cidr:`` / ``ip:`` / ``host:`` for the remaining shapes.

    Values that cannot be canonicalised (a relative URL such as
    ``http://login.php``) return an empty key so the caller can record them as
    an unresolved reference instead of a first-class asset.
    """

    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        try:
            parsed = urlparse(text)
        except Exception:  # noqa: BLE001 - a bad URL is simply not canonical
            return ""
        host = (parsed.hostname or "").lower()
        if not host or host.rsplit(".", 1)[-1] in _FILE_EXTENSION_LABELS:
            # "http://login.php" is a relative path that was mistaken for an
            # absolute URL: a file extension is never a top-level label, so the
            # value cannot be canonicalised as a URL.
            return ""
        scheme = (parsed.scheme or "").lower()
        try:
            port = parsed.port
        except ValueError:
            port = None
        default_port = {"http": 80, "https": 443}.get(scheme)
        port_part = "" if port in (None, default_port) else f":{port}"
        path = parsed.path or "/"
        if len(path) > 1:
            path = path.rstrip("/")
        return f"url:{scheme}://{host}{port_part}{path}"
    if "://" in text:
        scheme, _, rest = text.partition("://")
        host, port = _split_host_port(rest)
        if host and port:
            return f"service:{host.lower()}:{port}"
        if host:
            return f"host:{host.lower()}"
        return ""
    if "/" in text:
        network, _, prefix = text.partition("/")
        if prefix.isdigit() and _looks_like_ip_literal(network):
            return f"cidr:{network}/{prefix}"
    if _looks_like_ip_literal(text):
        return f"ip:{text}"
    host, port = _split_host_port(text)
    if host and port:
        return f"service:{host.lower()}:{port}"
    if host:
        return f"host:{host.lower()}"
    return ""

def _web_service_label(observation: dict[str, Any]) -> str:
    if observation.get("url"):
        return str(observation["url"])
    scheme = observation.get("scheme") or observation.get("service") or "service"
    host = observation.get("host") or "unknown-host"
    port = observation.get("port")
    return f"{scheme}://{host}:{port}" if port else f"{scheme}://{host}"

def _external_ref_node(node_id: str) -> AssetGraphNode:
    """Node for an id that only appears in a relation.

    It stays a distinct layer-C node, but still carries a canonical key when the
    id happens to look like one, so the graph can be de-duplicated and counted
    the same way as the assets and services above it.
    """

    key = _canonical_graph_key("external_ref", str(node_id).split(":", 1)[-1])
    return AssetGraphNode(
        node_id=node_id,
        node_type="external_ref",
        label=node_id,
        metadata={
            "inferred_from_relation": True,
            "layer": "C",
            "canonical_key": key,
            "aliases": [node_id],
        },
    )

def _passive_discovery_relations_from_events(events: Iterable[AgentEvent]) -> tuple[AssetRelation, ...]:
    relations: list[AssetRelation] = []
    for event in events:
        if event.event_type != "passive_discovery.completed":
            continue
        raw_relations = event.payload.get("relations") if isinstance(event.payload, dict) else None
        if not isinstance(raw_relations, (list, tuple)):
            continue
        for item in raw_relations:
            if not isinstance(item, dict):
                continue
            try:
                relations.append(AssetRelation.model_validate(item))
            except ValueError:
                continue
    return tuple(_dedupe_asset_relations(relations))

def _dedupe_asset_relations(relations: Iterable[AssetRelation]) -> list[AssetRelation]:
    by_id = {relation.relation_id: relation for relation in relations}
    return [by_id[key] for key in sorted(by_id)]

def _graph_edges_from_relations(
    relations: Iterable[AssetRelation],
    resolve: Any,
) -> tuple[AssetGraphEdge, ...]:
    """One drawn line per real relation.

    Two defects made the asset graph unreadable on a real run: a relation whose source and
    target resolve to the same node (an observation that carried the asset's own id) drew a
    loop onto itself, and the same pair could arrive from more than one relation id, drawing
    the same line twice.  Neither says anything about the surface, so the projection merges
    them: self-loops are dropped, and duplicate pairs keep one line with the union of their
    evidence and the higher confidence.  The stored relations are untouched -- this is the
    read model the operator sees.
    """

    merged: dict[tuple[str, str, str], AssetGraphEdge] = {}
    for relation in relations:
        source_id = resolve(relation.from_asset_id)
        target_id = resolve(relation.to_asset_id)
        if not source_id or not target_id or source_id == target_id:
            continue
        relation_type = relation.relation_type.value
        key = (source_id, target_id, relation_type)
        evidence = tuple(ref.evidence_id for ref in relation.evidence_refs)
        existing = merged.get(key)
        if existing is None:
            merged[key] = AssetGraphEdge(
                edge_id=relation.relation_id,
                source_id=source_id,
                target_id=target_id,
                relation_type=relation_type,
                confidence=relation.confidence,
                evidence_ids=evidence,
            )
            continue
        merged[key] = existing.model_copy(
            update={
                "evidence_ids": tuple(dict.fromkeys([*existing.evidence_ids, *evidence])),
                "confidence": max(existing.confidence, relation.confidence),
            }
        )
    return tuple(merged.values())


_HTTP_OBSERVING_TOOLS = frozenset(
    {
        "httpx",
        "httpx_probe",
        "curl_http_probe",
        "katana",
        "nuclei",
        "nuclei_safe",
        "whatweb",
        "whatweb_fingerprint",
        "wafw00f",
        "cdncheck",
        "browser_verify",
    }
)

def _protocol_claim(label: str) -> str:
    """The protocol part of a service label ("jetdirect://h:9100" -> "jetdirect")."""

    head, separator, _rest = str(label or "").partition("://")
    return head if separator else ""

def _protocol_is_observed(label: str, metadata: Any) -> bool:
    """Whether this service reading comes from an HTTP conversation rather than a port guess."""

    claim = _protocol_claim(label).lower()
    if claim in {"http", "https"}:
        return True
    if not isinstance(metadata, dict):
        return False
    if metadata.get("status_code") or metadata.get("title"):
        return True
    tool = str(metadata.get("source_tool") or "").lower()
    return tool in _HTTP_OBSERVING_TOOLS


__all__ = [
    "_build_asset_graph",
    "_canonical_graph_key",
    "_dedupe_asset_relations",
    "_external_ref_node",
    "_graph_edges_from_relations",
    "_looks_like_ip_literal",
    "_passive_discovery_relations_from_events",
    "_split_host_port",
    "_web_service_label",
]

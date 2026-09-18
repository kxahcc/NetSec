"""Asset graph identity (design review 05).

The same host:port must be one node no matter which layer discovered it, the
protocol name is an attribute rather than part of the identity, and a value
that cannot be canonicalised (a relative URL) must not become a first-class
asset.
"""

from __future__ import annotations

from netsec_control_plane.app_helpers import _canonical_graph_key
from netsec_control_plane.app_helpers import _graph_edges_from_relations
from netsec_v2_contracts.models import AssetRelation, RelationType


def test_url_key_ignores_default_port_and_trailing_slash() -> None:
    assert _canonical_graph_key("url", "http://Host.Example:80/a/") == "url:http://host.example/a"
    assert _canonical_graph_key("url", "https://host.example/a") == "url:https://host.example/a"
    assert _canonical_graph_key("url", "http://host.example:9100/") == "url:http://host.example:9100/"


def test_service_identity_is_host_and_port_not_protocol_name() -> None:
    assert _canonical_graph_key("web_service", "jetdirect://192.168.78.1:9100") == (
        "service:192.168.78.1:9100"
    )
    assert _canonical_graph_key("web_service", "tcp/9100://192.168.78.1:9100") == (
        "service:192.168.78.1:9100"
    )
    assert _canonical_graph_key("web_service", "postgresql://db.internal:5432") == (
        "service:db.internal:5432"
    )


def test_host_ip_and_cidr_shapes() -> None:
    assert _canonical_graph_key("subdomain", "App.Example.COM.") == "host:app.example.com."
    assert _canonical_graph_key("ip", "192.168.78.1") == "ip:192.168.78.1"
    assert _canonical_graph_key("cidr", "192.168.78.0/24") == "cidr:192.168.78.0/24"
    assert _canonical_graph_key("ip", "192.168.78.1/32") == "cidr:192.168.78.1/32"


def test_relative_url_is_not_canonical() -> None:
    """``http://login.php`` used to become an asset node; it must be rejected so
    the caller can record it as an unresolved reference."""

    assert _canonical_graph_key("url", "http://login.php") == ""
    assert _canonical_graph_key("url", "") == ""


def _relation(relation_id: str, source: str, target: str) -> AssetRelation:
    return AssetRelation(
        relation_id=relation_id,
        from_asset_id=source,
        to_asset_id=target,
        relation_type=RelationType.HOSTS_SERVICE,
        confidence=0.6,
    )


def test_a_relation_to_itself_is_not_drawn() -> None:
    """An observation carrying the asset's own id used to draw a loop onto the node."""

    edges = _graph_edges_from_relations(
        [_relation("rel-1", "asset-url", "asset-url")],
        lambda node_id: node_id,
    )
    assert edges == ()


def test_the_same_pair_draws_one_line_with_both_evidence_ids() -> None:
    """Two relation ids for the same (source, type, target) used to draw the line twice."""

    edges = _graph_edges_from_relations(
        [_relation("rel-1", "asset-url", "svc-9100"), _relation("rel-2", "asset-url", "svc-9100")],
        lambda node_id: node_id,
    )
    assert len(edges) == 1
    assert edges[0].source_id == "asset-url"
    assert edges[0].target_id == "svc-9100"


def test_distinct_pairs_are_kept() -> None:
    edges = _graph_edges_from_relations(
        [_relation("rel-1", "a", "b"), _relation("rel-2", "a", "c")],
        lambda node_id: node_id,
    )
    assert sorted((edge.source_id, edge.target_id) for edge in edges) == [("a", "b"), ("a", "c")]

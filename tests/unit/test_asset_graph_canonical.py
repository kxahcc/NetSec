"""Asset graph identity (design review 05).

The same host:port must be one node no matter which layer discovered it, the
protocol name is an attribute rather than part of the identity, and a value
that cannot be canonicalised (a relative URL) must not become a first-class
asset.
"""

from __future__ import annotations

from netsec_control_plane.app_helpers import _canonical_graph_key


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

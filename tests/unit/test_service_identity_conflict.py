"""One endpoint is one service; the protocol is an attribute (ledger C.48b).

The same host:port reached the graph twice -- once as a port scan's guess ("jetdirect://h:9100"),
once as an HTTP probe's observation ("http://h:9100") -- because the service id and the node label
both carried the protocol.  A DVWA on port 9100 was therefore presented as two identities, and the
guess could win the label simply by arriving first.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from netsec_control_plane.app_helpers import _build_asset_graph  # noqa: E402
from netsec_v2_contracts.models import WebServiceObservation, WebSurface  # noqa: E402
from netsec_web_intel_agent.web_surface import _service_id  # noqa: E402


def test_the_endpoint_is_the_identity_not_the_protocol() -> None:
    guessed = _service_id(host="192.168.78.1", port=9100, service="jetdirect")
    observed = _service_id(host="192.168.78.1", port=9100, service="http")
    assert guessed == observed, "the same endpoint still gets two identities"
    assert _service_id(host="192.168.78.1", port=5432, service="postgresql") != guessed


class _Assessment:
    """The one field the graph builder reads from an assessment record."""

    def __init__(self, observations: tuple[WebServiceObservation, ...]) -> None:
        self.web_surface = WebSurface(service_observations=observations)
        self.relations = ()
        self.candidate_findings = ()
        self.evidence_refs = ()


def test_an_observed_protocol_wins_the_node_label() -> None:
    guess = WebServiceObservation(
        service_id="websvc_guess",
        host="192.168.78.1",
        port=9100,
        service="jetdirect",
        scheme="jetdirect",
        url="jetdirect://192.168.78.1:9100",
        source_tool="nmap",
    )
    observed = WebServiceObservation(
        service_id="websvc_observed",
        host="192.168.78.1",
        port=9100,
        service="http",
        scheme="http",
        url="http://192.168.78.1:9100/",
        status_code=200,
        title="Damn Vulnerable Web Application",
        source_tool="httpx_probe",
    )
    graph = _build_asset_graph(
        "eng-identity",
        assets=(),
        assessment=_Assessment((guess, observed)),
    )
    assert len(graph.nodes) == 1, "one endpoint must be one node"
    node = graph.nodes[0]
    assert node.label.startswith("http://"), f"the guess won the label: {node.label}"
    assert "jetdirect://192.168.78.1:9100" in (node.metadata.get("aliases") or [])

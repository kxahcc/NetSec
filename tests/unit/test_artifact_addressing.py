"""F28: one address space, stated once, and the reader handles every route in it."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_v2_contracts import (  # noqa: E402
    LOADER_RESOURCE_ROUTES,
    READER_RESOURCE_ROUTES,
    ToolResourceReadMode,
    ToolResourceReadRequest,
    ToolArtifactReference,
    ToolResultEnvelope,
    classify_resource_uri,
    resource_read_rule,
    resource_uri_documentation,
    supported_uri_hint,
)
from netsec_control_plane.resource_reader import (  # noqa: E402
    ResourceReferenceIndex,
    _read_virtual_resource,
)


class _NullStore:
    """Just enough store for the routes that build a payload from state."""

    def get_engagement(self, engagement_id: str) -> object:
        return type("Engagement", (), {"scope_snapshot": {}})()

    def list_assets(self, engagement_id: str) -> tuple:
        return ()

    def get_web_assessment(self, engagement_id: str) -> None:
        return None

    def list_host_runs(self, engagement_id: str) -> tuple:
        return ()


def _request(uri: str) -> ToolResourceReadRequest:
    return ToolResourceReadRequest(
        actor_id="tester", uri=uri, mode=ToolResourceReadMode.HEAD, reason="test"
    )


def _read(uri: str, *, loader=None, workspace_root: Path | None = None):
    return _read_virtual_resource(
        _request(uri),
        ResourceReferenceIndex(),
        store=_NullStore(),
        engagement_id="eng-test",
        events=(),
        workspace_root=workspace_root or Path.cwd(),
        virtual_resource_loader=loader,
    )


#: Routes that address one object, so the reader needs an id/path after the route.
_ROUTES_NEEDING_A_PATH = frozenset(
    {
        "tool-result-envelope",
        "tool-result-envelopes",
        "event",
        "events",
        "evidence",
        "evidence-ref",
        "assets",
        "asset",
        "context",
        "artifacts",
        "artifact",
    }
)


def _uri_for(name: str) -> str:
    return f"netsec://{name}" + ("/object-1" if name in _ROUTES_NEEDING_A_PATH else "")


def test_every_advertised_reader_route_is_actually_handled() -> None:
    for name, _description in READER_RESOURCE_ROUTES:
        response = _read(_uri_for(name))
        if name in {"artifacts", "artifact"}:
            # Handled by the local artifact lane, not the virtual dispatch.
            assert response is None, name
            continue
        assert response is not None, name
        assert response.status != "unsupported", (name, response.status, response.warnings)


def test_tool_envelope_reads_follow_raw_stdout_directly(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "artifacts" / "run-1"
    artifact_dir.mkdir(parents=True)
    artifact_path = artifact_dir / "stdout.txt"
    artifact_path.write_text("HTTP/1.1 200 OK\n\n<title>DVWA</title>", encoding="utf-8")
    index = ResourceReferenceIndex()
    index.envelope_by_id["env-1"] = ToolResultEnvelope(
        envelope_id="env-1",
        tool_id="curl_http_probe",
        status="success",
        summary="probe",
        artifact_refs=(
            ToolArtifactReference(
                artifact_uri="artifacts/run-1/stdout.txt",
                artifact_kind="raw_stdout",
                mime_type="text/plain",
            ),
        ),
    )

    response = _read_virtual_resource(
        _request("netsec://tool-result-envelope/env-1"),
        index,
        store=_NullStore(),
        engagement_id="eng-test",
        events=(),
        workspace_root=tmp_path,
    )

    assert response is not None
    assert response.status == "ok"
    assert response.resolved_uri == "artifacts/run-1/stdout.txt"
    assert "HTTP/1.1 200 OK" in response.text


def test_short_toolenv_read_resolves_to_the_exact_evidence_alias(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "artifacts" / "run-1"
    artifact_dir.mkdir(parents=True)
    artifact_path = artifact_dir / "setup.txt"
    artifact_path.write_text("Setup :: DVWA\nwww-data", encoding="utf-8")
    index = ResourceReferenceIndex()
    index.evidence_by_id["ev_tool_abcd1234"] = SimpleNamespace(
        evidence_id="ev_tool_abcd1234",
        artifact_uri="artifacts/run-1/setup.txt",
        artifact_hash="sha256:test",
    )

    response = _read_virtual_resource(
        _request("netsec://tool-result-envelope/toolenv_abcd1234"),
        index,
        store=_NullStore(),
        engagement_id="eng-test",
        events=(),
        workspace_root=tmp_path,
    )

    assert response is not None
    assert response.status == "ok"
    assert response.resolved_uri == "artifacts/run-1/setup.txt"
    assert response.evidence_refs == ("ev_tool_abcd1234",)
    assert "www-data" in response.text


def test_tool_envelope_root_jsonpath_reads_raw_stdout(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "artifacts" / "run-1"
    artifact_dir.mkdir(parents=True)
    artifact_path = artifact_dir / "stdout.json"
    artifact_path.write_text('{"change":{"status":"ok"}}', encoding="utf-8")
    index = ResourceReferenceIndex()
    index.envelope_by_id["env-1"] = ToolResultEnvelope(
        envelope_id="env-1",
        tool_id="http_state_change_workflow",
        status="success",
        summary="state change",
        artifact_refs=(
            ToolArtifactReference(
                artifact_uri="artifacts/run-1/stdout.json",
                artifact_kind="raw_stdout",
                mime_type="application/json",
            ),
        ),
    )
    request = ToolResourceReadRequest(
        actor_id="tester",
        uri="netsec://tool-result-envelope/env-1",
        mode=ToolResourceReadMode.JSONPATH,
        query="$",
        reason="test",
    )

    response = _read_virtual_resource(
        request,
        index,
        store=_NullStore(),
        engagement_id="eng-test",
        events=(),
        workspace_root=tmp_path,
    )

    assert response is not None
    assert response.status == "ok"
    assert response.resolved_uri == "artifacts/run-1/stdout.json"
    assert response.json_value == {"change": {"status": "ok"}}
    assert '"change"' in response.text


def test_every_advertised_catalog_route_reaches_the_loader() -> None:
    for name, _description in LOADER_RESOURCE_ROUTES:
        response = _read(f"netsec://{name}", loader=lambda uri: {"uri": uri, "ok": True})
        assert response is not None, name
        assert response.status != "unsupported", (name, response.status, response.warnings)


def test_an_unknown_route_answers_with_the_address_space() -> None:
    """The tool description promises this; before F28 the answer was a dead end."""

    response = _read("netsec://context-does-not-exist")
    assert response is not None
    assert response.status == "unsupported"
    warnings = " ".join(response.warnings)
    assert "supported netsec:// routes" in warnings
    # Every advertised route is named, so the next attempt can be right.
    for name, _description in (*READER_RESOURCE_ROUTES, *LOADER_RESOURCE_ROUTES):
        assert f"netsec://{name}" in warnings, name


def test_the_schema_description_names_all_three_uri_forms() -> None:
    description = resource_uri_documentation()
    assert "netsec://<route>" in description
    for form, _why in (("artifacts/runs/<run_id>/...", "relative"), ("file:/absolute/path", "file")):
        assert form in description, form
    # Canonical routes only: aliases stay in the hint, not in the one-liner.
    assert "agent-context" not in description
    assert "current-context" in description
    assert "tool-inventory" in description


def test_uri_forms_are_classified_apart() -> None:
    assert classify_resource_uri("") == "empty"
    assert classify_resource_uri("netsec://current-context") == "netsec-route"
    assert classify_resource_uri("netsec://artifacts/runs/r1/artifacts/x.txt") == "netsec-artifact"
    # A plausible route that never existed is its own bucket -- that is the
    # difference between "the file moved" and "the model is guessing routes".
    # ``context`` is a real route that addresses one task, so a bare
    # ``netsec://context`` is the *route* form with nothing to read -- the
    # distinction the reading needs is "route exists" vs "route was invented".
    assert classify_resource_uri("netsec://context") == "netsec-route"
    assert classify_resource_uri("netsec://context-does-not-exist") == "netsec-unknown-route"
    assert classify_resource_uri("file:/tmp/x.txt") == "file"
    assert classify_resource_uri("artifacts/runs/r1/artifacts/x.txt") == "relative-path"
    assert classify_resource_uri("/tmp/x.txt") == "absolute-path"
    assert classify_resource_uri("https://example.test/x") == "unknown-scheme"


def test_the_bootstrap_schema_and_the_reader_share_one_documentation() -> None:
    from agent.integrations.mcp import resource_read_descriptor

    descriptor = resource_read_descriptor()
    assert descriptor["inputSchema"]["properties"]["uri"]["description"] == resource_uri_documentation()
    assert len(supported_uri_hint()) >= len(READER_RESOURCE_ROUTES) + len(LOADER_RESOURCE_ROUTES) + 1


def test_every_node_is_told_the_payload_keys_are_not_addresses() -> None:
    """F44: r21's four unresolvable reads were all ``netsec://<a key it can see>``."""

    from netsec_control_plane.evidence_standard import render_evidence_skeleton

    rule = resource_read_rule()
    assert "不是" in rule and "netsec://<route>" in rule
    skeleton = render_evidence_skeleton()
    assert skeleton["resource_read_rule"] == rule
    # The skeleton still carries no target detail of any kind.
    assert "http" not in str(skeleton).lower().replace("netsec://", "")

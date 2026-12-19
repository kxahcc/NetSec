from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_control_plane.api_contracts import (  # noqa: E402
    ApiContractImportRequest,
    ApiContractStore,
    plan_api_workorders,
)
from netsec_control_plane.payload_generator import generate_payloads  # noqa: E402
from netsec_control_plane.proxy_bridge import build_proxy_command, send_raw_tcp  # noqa: E402
from netsec_control_plane.secret_scan import scan_artifact_path, scan_text_for_secrets  # noqa: E402


def test_payload_generator_classes_and_encodings() -> None:
    sqli = generate_payloads("sqli", limit=3, encoding="none")
    assert len(sqli) == 3
    assert sqli[0]["name"] == "single-quote:none"
    url = generate_payloads("sqli", limit=2, encoding="url")
    assert "%" in url[0]["value"]
    upper = generate_payloads("command_injection", limit=2, encoding="upper")
    assert upper[0]["value"] == upper[0]["value"].upper()
    assert generate_payloads("unknown", limit=2) == ()


def test_secret_scan_finds_and_redacts(tmp_path: Path) -> None:
    text = (
        "aws_key=AKIAIOSFODNN7EXAMPLE\n"
        "token=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
    )
    matches = scan_text_for_secrets(text)
    types = {item.secret_type for item in matches}
    assert "aws_access_key" in types
    assert "github_token" in types
    assert "private_key" in types
    assert all("<redacted>" in item.preview or "PRIVATE KEY" in item.preview for item in matches)

    secret_file = tmp_path / "tmp" / "leak.txt"
    secret_file.parent.mkdir(parents=True)
    secret_file.write_text(text, encoding="utf-8")
    file_matches = scan_artifact_path(str(secret_file))
    assert any(item.secret_type == "aws_access_key" for item in file_matches)
    outside = tmp_path / "outside.txt"
    outside.write_text("AKIAIOSFODNN7EXAMPLE", encoding="utf-8")
    assert scan_artifact_path(str(outside)) == ()


def test_proxy_command_builders() -> None:
    mitm = build_proxy_command(kind="mitm", listen_port=8081, outfile="artifacts/proxy/a.flows")
    assert mitm[0] == "mitmdump"
    assert "-w" in mitm
    forward = build_proxy_command(kind="forward", listen_port=9090, target="10.0.0.5:445")
    assert forward[0] == "socat"
    assert "TCP-LISTEN:9090" in forward[1]
    assert "TCP:10.0.0.5:445" in forward[2]
    listen = build_proxy_command(kind="listen", listen_port=4444)
    assert listen[0] == "nc"
    assert "-lvnp" in listen
    assert "4444" in listen
    reverse = build_proxy_command(kind="reverse", listen_port=0, target="10.0.0.5:4444")
    assert reverse[0] == "socat"
    assert "TCP:10.0.0.5:4444" in reverse[1]
    assert "stdio" in reverse[2]
    try:
        build_proxy_command(kind="forward", listen_port=9090, target="")
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_send_raw_tcp_validates_target_and_builds_bounded_result() -> None:
    invalid = send_raw_tcp("not-a-hostport", "x")
    assert invalid["status"] == "invalid_target"
    assert "host:port" in invalid["error"]


def test_api_contract_plan_generates_channel_workorders(tmp_path: Path) -> None:
    store = ApiContractStore(tmp_path / "api-contracts.json")
    contract = store.create(
        "eng-1",
        ApiContractImportRequest(
            source="openapi",
            name="orders-api",
            base_url="https://app.example.test",
            spec={
                "security": [{"apiKey": []}],
                "paths": {
                    "/orders": {
                        "post": {"operationId": "createOrder", "requestBody": {"required": True}},
                        "get": {"operationId": "listOrders"},
                    },
                    "/orders/{id}": {
                        "get": {"operationId": "getOrder", "parameters": [{"name": "id", "in": "path"}]}
                    },
                },
            },
        ),
    )
    workorders = plan_api_workorders(contract)
    by_method_path = {f"{o.method} {o.path}": o for o in workorders}
    post = by_method_path["POST /orders"]
    assert "injection:sql" in post.test_plan
    assert "mass_assignment" in post.test_plan
    assert "auth:bypass_probe" in post.test_plan
    idor = by_method_path["GET /orders/{id}"]
    assert "access_control:idor" in idor.test_plan
    assert all(order.url.startswith("https://app.example.test") for order in workorders)


def test_self_built_tools_registered_in_registry() -> None:
    registry = ToolRegistry.from_file(
        Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
    )
    for tool_id in (
        "api_contract_plan",
        "payload_generate",
        "secret_scan_run",
        "proxy_session_start",
        "proxy_session_status",
        "proxy_session_stop",
    ):
        tool = registry.get(tool_id)
        assert tool is not None, tool_id
        assert tool.input_schema is not None, tool_id

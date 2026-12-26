from __future__ import annotations

import json
import os
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/execution",
    "services/skills",
    "services/knowledge",
    "services/web_intel",
    "services/cli",
):
    path = str(ROOT / relative)
    if path not in sys.path:
        sys.path.insert(0, path)

from netsec_execution_service import EnvironmentProfileStore  # noqa: E402
from netsec_runtime_v3_cli.cli import build_parser, main as cli_main  # noqa: E402
from netsec_runtime_v3_cli.onboarding import (  # noqa: E402
    diagnose_runtime_home,
    environment_profile_store,
    initialize_runtime_home,
)
from netsec_runtime_v3_cli.runtime_home import RuntimeHome  # noqa: E402


def _home(tmp_path: Path) -> RuntimeHome:
    return RuntimeHome.discover(tmp_path / "home", project_root=ROOT)


def _json_output(capsys: pytest.CaptureFixture[str], *, code: int = 0) -> dict:
    captured = capsys.readouterr()
    assert captured.err == ""
    assert code == 0
    return json.loads(captured.out)


def test_init_creates_idempotent_portable_home_and_protects_durable_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_HOME", raising=False)
    monkeypatch.delenv("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES", raising=False)
    home = _home(tmp_path)

    first = initialize_runtime_home(home)
    manifest = json.loads(home.manifest_path.read_text(encoding="utf-8"))
    marker = home.config_dir / "durable-marker.txt"
    marker.write_text("keep", encoding="utf-8")
    second = initialize_runtime_home(home)

    assert first["schema_version"] == "netsec.runtime_v3_init/1"
    assert manifest["schema_version"] == "netsec.runtime_v3_home/1"
    assert manifest["path_profile"] == "portable"
    assert Path(manifest["paths"]["workspaces"]).is_dir()
    assert second["created_files"] == []
    assert marker.read_text(encoding="utf-8") == "keep"
    if os.name == "posix":
        assert stat.S_IMODE(home.secrets_dir.stat().st_mode) == 0o700

    store = environment_profile_store(home)
    assert store.path == home.environment_profiles_path
    assert {item.profile_id for item in store.list_profiles()} >= {
        "kali-full",
        "container-portable",
        "competition-isolated",
    }


def test_cli_parser_exposes_w2_product_commands() -> None:
    parser = build_parser()

    assert parser.parse_args(["init", "--json"]).command == "init"
    assert parser.parse_args(["doctor", "--probe"]).probe is True
    assert parser.parse_args(["serve", "--check"]).check is True
    assert parser.parse_args(["worker", "--once"]).once is True
    assert parser.parse_args(["env", "list"]).env_command == "list"
    assert parser.parse_args(
        [
            "env",
            "add",
            "ssh",
            "remote-vm",
            "--host",
            "vm.example",
            "--known-hosts",
            "known_hosts",
        ]
    ).environment_kind == "ssh"
    assert parser.parse_args(["env", "mcp", "list"]).mcp_command == "list"


def test_cli_env_add_readback_check_and_remove_all_supported_kinds(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = _home(tmp_path)
    initialize_runtime_home(home)
    shared = ["--home", str(home.root), "--json"]

    assert cli_main(
        [
            "env",
            "add",
            "local",
            "local-dev",
            "--workspace",
            str(home.workspaces_dir / "local-dev"),
            "--browser",
            "--pack",
            "exec-whitebox",
            *shared,
        ]
    ) == 0
    local = _json_output(capsys)
    assert local["profile"]["kind"] == "local_vm"
    assert local["profile"]["supports_browser"] is True
    assert local["profile"]["allowed_packs"] == ["exec-whitebox"]

    assert cli_main(
        [
            "env",
            "add",
            "ssh",
            "remote-browser",
            "--host",
            "remote.example",
            "--user",
            "operator",
            "--known-hosts",
            str(tmp_path / "known_hosts"),
            "--remote-workspace",
            "/srv/netsec",
            "--capability-worker",
            "--browser-worker",
            "--browser-executable",
            "/usr/bin/chromium",
            "--pack",
            "exec-whitebox",
            *shared,
        ]
    ) == 0
    remote = _json_output(capsys)
    assert remote["profile"]["kind"] == "hybrid"
    assert remote["profile"]["supports_browser"] is True
    remote_shell = remote["profile"]["limits"]["remote_shell"]
    assert remote_shell["capability_worker"] is True
    assert remote_shell["browser_worker"] is True
    assert remote_shell["browser_executable"] == "/usr/bin/chromium"

    assert cli_main(
        [
            "env",
            "add",
            "docker",
            "docker-challenge",
            "--image",
            "fixture/challenge:1",
            "--network-mode",
            "none",
            "--pack",
            "exec-whitebox",
            *shared,
        ]
    ) == 0
    docker = _json_output(capsys)
    container = docker["profile"]["limits"]["container"]
    assert docker["profile"]["kind"] == "container"
    assert container["mode"] == "docker"
    assert container["image"] == "fixture/challenge:1"
    assert container["network_mode"] == "none"

    assert cli_main(
        [
            "env",
            "add",
            "mcp",
            "remote-mcp",
            "--pack",
            "mcp",
            *shared,
        ]
    ) == 0
    mcp_profile = _json_output(capsys)
    assert mcp_profile["profile"]["kind"] == "remote_mcp"
    assert mcp_profile["profile"]["available_providers"] == [
        "internal_service",
        "remote_mcp",
    ]

    assert cli_main(["env", "list", *shared]) == 0
    listed = _json_output(capsys)
    indexed = {item["profile_id"]: item for item in listed["profiles"]}
    assert indexed["remote-browser"]["kind"] == "hybrid"
    assert indexed["docker-challenge"]["remote_access"] == "container"
    assert indexed["remote-mcp"]["remote_access"] == "remote_mcp"

    assert cli_main(["env", "show", "remote-browser", *shared]) == 0
    shown = _json_output(capsys)
    assert shown["spec"]["limits"]["remote_shell"]["browser_worker"] is True

    assert cli_main(["env", "check", "local-dev", *shared]) == 0
    readiness = _json_output(capsys)
    assert readiness["schema_version"] == "netsec.operator_environment_readiness/1"
    process = next(
        item for item in readiness["checks"] if item["check_id"] == "process_runner"
    )
    assert process["status"] == "available"
    assert all(
        item["capability_id"] != "forensics.pcap.summary"
        for item in readiness["capability_issues"]
    )

    assert cli_main(["env", "remove", "docker-challenge", *shared]) == 0
    removed = _json_output(capsys)
    assert "docker-challenge" not in removed["remaining_profiles"]
    assert "docker-challenge" not in {
        item.profile_id
        for item in EnvironmentProfileStore(
            home.environment_profiles_path,
            base_profiles_path=(
                ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml"
            ),
        ).list_profiles()
    }


def test_doctor_before_and_after_init_reports_actionable_checks(
    tmp_path: Path,
) -> None:
    home = _home(tmp_path)
    before = diagnose_runtime_home(home)
    home_check_before = next(
        item for item in before["checks"] if item["check_id"] == "runtime_home"
    )
    assert home_check_before["status"] == "warning"
    assert "netsec init" in home_check_before["repair_hint"]

    initialize_runtime_home(home)
    after = diagnose_runtime_home(home, environment_profile="kali-full")
    checks = {item["check_id"]: item for item in after["checks"]}

    assert after["schema_version"] == "netsec.runtime_v3_doctor/1"
    assert checks["python"]["status"] == "ok"
    assert checks["runtime_home"]["status"] == "ok"
    assert checks["environment_profiles"]["status"] == "ok"
    assert checks["environment:kali-full"]["status"] != "blocked"
    assert all(
        not (item["required"] and item["status"] == "blocked")
        for item in after["checks"]
    )


def test_serve_check_and_worker_once_use_runtime_home_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = _home(tmp_path)
    initialize_runtime_home(home)
    shared = ["--home", str(home.root), "--json"]

    assert cli_main(["serve", "--check", *shared]) == 0
    serve = _json_output(capsys)
    assert serve["schema_version"] == "netsec.runtime_v3_serve_check/1"
    assert serve["status"] == "ok"
    assert Path(serve["runtime_database_path"]).is_relative_to(home.root)

    assert cli_main(["worker", "--once", *shared]) == 0
    worker = _json_output(capsys)
    assert worker["schema_version"] == "netsec.runtime_v3_worker_once/1"
    assert worker["status"] == "ok"
    assert worker["recovered_runs"] == []
    assert worker["trigger_dispatches"]["schema_version"] == (
        "netsec.runtime_v3_trigger_dispatch_batch/1"
    )


def test_mcp_cli_add_probe_catalog_and_remove_round_trip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - stdlib callback name
            content_length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(content_length))
            method = str(payload.get("method") or "")
            if "id" not in payload:
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                result = {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fixture-mcp", "version": "1"},
                }
                session_id = "fixture-session"
            elif method == "tools/list":
                result = {
                    "tools": [
                        {
                            "name": "fixture_lookup",
                            "description": "Read-only fixture lookup.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"target": {"type": "string"}},
                            },
                            "annotations": {"readOnlyHint": True},
                        }
                    ]
                }
                session_id = "fixture-session"
            else:
                self.send_response(400)
                self.end_headers()
                return
            encoded = json.dumps(
                {"jsonrpc": "2.0", "id": payload["id"], "result": result}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", session_id)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *_args) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    home = _home(tmp_path)
    initialize_runtime_home(home)
    shared = ["--home", str(home.root), "--json"]
    url = f"http://127.0.0.1:{server.server_address[1]}/mcp"
    try:
        assert cli_main(
            [
                "env",
                "mcp",
                "add",
                "fixture-mcp",
                "--transport",
                "http",
                "--url",
                url,
                "--approved",
                *shared,
            ]
        ) == 0
        saved = _json_output(capsys)
        assert saved["connector"]["server_id"] == "fixture-mcp"
        assert saved["connector"]["approval_status"] == "approved"

        assert cli_main(
            [
                "env",
                "mcp",
                "probe",
                "fixture-mcp",
                "--timeout-seconds",
                "5",
                *shared,
            ]
        ) == 0
        probed = _json_output(capsys)
        assert probed["status"] == "ok"
        assert probed["tool_count"] == 1
        assert probed["persisted_tool_count"] == 1
        assert probed["discovered_tools"][0]["tool_name"] == "fixture_lookup"

        assert cli_main(["env", "mcp", "list", *shared]) == 0
        listed = _json_output(capsys)
        fixture = next(
            item
            for item in listed["connectors"]
            if item["server_id"] == "fixture-mcp"
        )
        assert fixture["availability"] == "configured"
        assert any(
            item["server_id"] == "fixture-mcp"
            and item["tool_name"] == "fixture_lookup"
            for item in listed["tool_schemas"]
        )

        assert cli_main(["env", "mcp", "remove", "fixture-mcp", *shared]) == 0
        removed = _json_output(capsys)
        assert "fixture-mcp" not in removed["remaining_connector_ids"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

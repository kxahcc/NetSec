from __future__ import annotations

import json
import socket
import sys
import threading
import zipfile
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/execution",
):
    path = str(ROOT / relative)
    if path not in sys.path:
        sys.path.insert(0, path)

from agent.providers.providers import LocalProcessRunner, ProcessResult  # noqa: E402
from agent.runtime import build_domain_pack_registry  # noqa: E402
from agent.tools.adversarial_live_pack import (  # noqa: E402
    build_adversarial_live_pack,
    capture_unix_telemetry_socket,
    tail_adversarial_telemetry,
)
from agent.tools.capability_outputs import CAPABILITY_OUTPUT_KINDS  # noqa: E402
from agent.tools.network_tunnel_pack import build_network_tunnel_pack  # noqa: E402
from agent.tools.repair_project_pack import inspect_project  # noqa: E402
from agent.tools.reverse_depth_pack import (  # noqa: E402
    decompile_apk_with_jadx,
    decompile_with_ghidra,
    inspect_libc_heap_surface,
)
from agent.tools.vulnerability_active_pack import (  # noqa: E402
    SEMGREP_BUILTIN_RULES,
    run_afl_bounded,
    scan_with_semgrep,
)
from netsec_control_plane.runtime_v3_capability_result_dispatch import (  # noqa: E402
    dispatch_capability_result,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    Observation,
    TaskSpec,
)


class _Runner:
    def __init__(self, callback):
        self.callback = callback
        self.calls: list[list[str]] = []

    def run(self, argv, *, cwd=None, env=None, input_text=None):
        del cwd, env, input_text
        command = [str(item) for item in argv]
        self.calls.append(command)
        return self.callback(command)


def _observation(kind: str, result: dict[str, Any], capability: str) -> Observation:
    return Observation(
        observation_id=f"obs-{capability}",
        run_id="run-w3",
        step=0,
        kind=kind,
        status=result.get("status", "ok"),
        source_capability=capability,
        trust_level="capability",
        summary=str(result.get("summary") or ""),
        target="workspace://fixture",
        payload=dict(result.get("payload") or {}),
    )


def _arg_after(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


def test_ghidra_and_jadx_handlers_return_structured_decompilation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    binary = workspace / "sample.elf"
    binary.write_bytes(b"\x7fELFfixture")
    apk = workspace / "sample.apk"
    apk.write_bytes(b"PK\x03\x04fixture")

    def ghidra_callback(argv):
        export_path = Path(argv[argv.index("-postScript") + 2])
        assert not any(part.startswith(".") for part in Path(argv[1]).parts)
        export_path.write_text(
            "NETSEC_GHIDRA_BEGIN\t00401000\tmain\n"
            "int main(void) { return 0; }\n"
            "NETSEC_GHIDRA_END\n"
            "NETSEC_GHIDRA_BEGIN\t00401020\twin\n"
            "void win(void) {}\n"
            "NETSEC_GHIDRA_END\n"
            "NETSEC_GHIDRA_TRUNCATED\n",
            encoding="utf-8",
        )
        assert "NetSecDecompileExport.java" in " ".join(argv)
        return ProcessResult(exit_code=0, stdout="analysis complete", stderr="")

    monkeypatch.setattr("agent.tools.reverse_depth_pack._ghidra_headless", lambda: "analyzeHeadless")
    ghidra_runner = _Runner(ghidra_callback)
    ghidra = decompile_with_ghidra(
        {"path": "sample.elf", "max_functions": 2, "function_filter": "main"},
        workspace,
        ghidra_runner,
    )
    assert ghidra["status"] == "ok"
    assert ghidra["payload"]["backend"] == "ghidra"
    assert ghidra["payload"]["function_count"] == 2
    assert ghidra["payload"]["functions"][0]["name"] == "main"
    assert ghidra["payload"]["truncated"] is True
    assert ghidra["payload"]["sha256"]
    ghidra_output = workspace / ghidra["payload"]["output_path"]
    assert ghidra_output.is_file()
    assert "NETSEC_GHIDRA_BEGIN" in ghidra_output.read_text(encoding="utf-8")
    ghidra_observation = _observation(
        "binary_decompilation", ghidra, "reverse.ghidra.decompile"
    )
    ghidra_assets, ghidra_coverage, ghidra_signals, ghidra_relations, _delivery, handled = dispatch_capability_result(
        "binary_decompilation", ghidra["payload"], ghidra_observation
    )
    assert handled is True
    assert {"binary_artifact", "binary_function"} <= {item.asset_type for item in ghidra_assets}
    assert any(item.relation_type == "decompiled_from" for item in ghidra_relations)
    assert any(item.surface == "binary_decompilation" for item in ghidra_coverage)
    assert any(item.signal_type == "binary_decompilation_completed" for item in ghidra_signals)

    def jadx_callback(argv):
        output = Path(_arg_after(argv, "-d"))
        source = output / "com" / "example" / "MainActivity.java"
        source.parent.mkdir(parents=True)
        source.write_text(
            "package com.example;\n"
            "public class MainActivity {\n"
            "  public void onCreate() { helper(); }\n"
            "  private String helper() { return \"ok\"; }\n"
            "}\n",
            encoding="utf-8",
        )
        return ProcessResult(exit_code=0, stdout="done", stderr="")

    jadx = decompile_apk_with_jadx(
        {"path": "sample.apk", "max_files": 10},
        workspace,
        _Runner(jadx_callback),
    )
    assert jadx["status"] == "ok"
    assert jadx["payload"]["backend"] == "jadx"
    assert jadx["payload"]["file_count"] == 1
    source_row = jadx["payload"]["files"][0]
    assert source_row["package"] == "com.example"
    assert "MainActivity" in source_row["classes"]
    assert {item["name"] for item in source_row["methods"]} >= {"onCreate", "helper"}
    jadx_output = workspace / jadx["payload"]["output_path"]
    assert jadx_output.is_file()
    with zipfile.ZipFile(jadx_output) as archive:
        assert "sources/com/example/MainActivity.java" in archive.namelist()
        assert "manifest.json" in archive.namelist()
    jadx_observation = _observation(
        "mobile_decompilation", jadx, "mobile.apk.decompile"
    )
    jadx_assets, jadx_coverage, jadx_signals, jadx_relations, _delivery, handled = dispatch_capability_result(
        "mobile_decompilation", jadx["payload"], jadx_observation
    )
    assert handled is True
    assert {"mobile_source_file", "mobile_class", "mobile_method"} <= {
        item.asset_type for item in jadx_assets
    }
    assert {"decompiled_from", "contains_class", "declares_method"} <= {
        item.relation_type for item in jadx_relations
    }
    assert any(item.surface == "mobile_decompilation" for item in jadx_coverage)
    assert any(item.signal_type == "mobile_decompilation_completed" for item in jadx_signals)


def test_libc_heap_surface_detects_glibc_build_id_and_symbols(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    libc = workspace / "libc.so.6"
    libc.write_bytes(b"\x7fELF GLIBC_2.2.5 GLIBC_2.36 heap fixture")

    def callback(argv):
        if "-n" in argv:
            return ProcessResult(
                exit_code=0,
                stdout="Build ID: 0123abcd\n",
                stderr="",
            )
        return ProcessResult(
            exit_code=0,
            stdout=(
                "  1: 00000000000a0000 100 FUNC GLOBAL DEFAULT 15 __libc_malloc@@GLIBC_2.2.5\n"
                "  2: 00000000000b0000 100 FUNC GLOBAL DEFAULT 15 free@@GLIBC_2.2.5\n"
                "  3: 00000000000c0000 100 FUNC GLOBAL DEFAULT 15 system@@GLIBC_2.2.5\n"
            ),
            stderr="",
        )

    result = inspect_libc_heap_surface({"path": "libc.so.6"}, workspace, _Runner(callback))
    assert result["status"] == "ok"
    assert result["payload"]["glibc_version"] == "2.36"
    assert result["payload"]["build_id"] == "0123abcd"
    assert {"__libc_malloc", "free", "system"} <= set(result["payload"]["heap_symbols"])
    observation = _observation("pwn_heap_surface", result, "pwn.libc.inspect")
    assets, coverage, signals, relations, _delivery, handled = dispatch_capability_result(
        "pwn_heap_surface", result["payload"], observation
    )
    assert handled is True
    assert {"binary_artifact", "binary_symbol"} <= {item.asset_type for item in assets}
    assert any(item.relation_type == "contains_symbol" for item in relations)
    assert any(item.surface == "pwn_heap_surface" for item in coverage)
    assert any(item.signal_type == "pwn_heap_surface" for item in signals)


def test_semgrep_provider_uses_builtin_taint_rules_and_returns_vulnerability_assets(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "app.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
    assert "mode: taint" in SEMGREP_BUILTIN_RULES

    def callback(argv):
        rules = Path(_arg_after(argv, "--config"))
        if not rules.is_absolute():
            rules = workspace / rules
        assert rules.is_file()
        assert "netsec.taint.python-dangerous-sink" in rules.read_text(encoding="utf-8")
        return ProcessResult(
            exit_code=1,
            stdout=json.dumps(
                {
                    "version": "1.100.0",
                    "results": [
                        {
                            "check_id": "netsec.taint.python-dangerous-sink",
                            "path": "app.py",
                            "start": {"line": 2, "col": 1},
                            "end": {"line": 2, "col": 10},
                            "extra": {
                                "message": "tainted input reaches os.system",
                                "severity": "ERROR",
                                "fingerprint": "w3-semgrep-fixture",
                            },
                        }
                    ],
                    "errors": [],
                }
            ),
            stderr="",
        )

    result = scan_with_semgrep({"path": "app.py", "limit": 10}, workspace, _Runner(callback))
    assert result["status"] == "ok"
    assert result["kind"] == "vuln_sarif_report"
    assert result["payload"]["analysis_format"] == "semgrep"
    assert result["payload"]["engine"] == "semgrep"
    assert result["payload"]["rule_source"] == "builtin"
    assert result["payload"]["projected_results"] == 1
    assert result["payload"]["results"][0]["rule_id"] == "netsec.taint.python-dangerous-sink"
    assert result["payload"]["source"] == "app.py"
    report_path = workspace / result["payload"]["report_path"]
    assert report_path.is_file()
    assert json.loads(report_path.read_text(encoding="utf-8"))["results"][0]["check_id"] == "netsec.taint.python-dangerous-sink"

    observation = _observation("vuln_sarif_report", result, "vuln.semgrep.scan")
    assets, coverage, signals, _relations, _delivery, handled = dispatch_capability_result(
        "vuln_sarif_report",
        result["payload"],
        observation,
    )
    assert handled is True
    assert any(item.asset_type == "vulnerability" for item in assets)
    assert any(item.surface == "vulnerability" for item in coverage)
    assert any(item.signal_type == "vulnerability_scan_results" for item in signals)


def test_afl_provider_collects_bounded_stats_crashes_and_normality(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "target").write_bytes(b"ELF")
    (workspace / "seeds").mkdir()
    (workspace / "seeds" / "seed.bin").write_bytes(b"A")

    def callback(argv):
        output = Path(_arg_after(argv, "-o"))
        if not output.is_absolute():
            output = workspace / output
        default = output / "default"
        (default / "crashes").mkdir(parents=True)
        (default / "hangs").mkdir()
        (default / "queue").mkdir()
        (default / "crashes" / "id-000000").write_bytes(b"crash")
        (default / "queue" / "seed").write_bytes(b"A")
        (default / "fuzzer_stats").write_text(
            "execs_done : 42\nexecs_per_sec : 10.5\npaths_total : 3\n",
            encoding="utf-8",
        )
        assert Path(argv[argv.index("--") + 1]) == (workspace / "target").resolve()
        return ProcessResult(exit_code=0, stdout="afl done", stderr="")

    result = run_afl_bounded(
        {"binary": "target", "seeds": "seeds", "duration_seconds": 2},
        workspace,
        _Runner(callback),
    )
    assert result["status"] == "ok"
    assert result["payload"]["stats"]["execs_done"] == 42
    assert result["payload"]["crash_count"] == 1
    assert result["payload"]["crashes"][0]["name"] == "id-000000"
    assert result["payload"]["hang_count"] == 0
    afl_output = workspace / result["payload"]["output_path"]
    assert afl_output.is_file()
    with zipfile.ZipFile(afl_output) as archive:
        assert "default/crashes/id-000000" in archive.namelist()
        assert "default/fuzzer_stats" in archive.namelist()
        assert archive.read("default/crashes/id-000000") == b"crash"

    observation = _observation("vuln_fuzz_run", result, "vuln.afl.fuzz")
    assets, coverage, signals, _relations, _delivery, handled = dispatch_capability_result(
        "vuln_fuzz_run",
        result["payload"],
        observation,
    )
    assert handled is True
    assert {item.asset_type for item in assets} == {"fuzz_campaign", "fuzz_crash"}
    assert any(item.surface == "vulnerability_fuzz" for item in coverage)
    assert any(item.signal_type == "vulnerability_fuzz_results" for item in signals)


def test_type_aware_project_graph_adds_typescript_maven_gradle_and_npm_edges(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    project = workspace / "repo"
    project.mkdir()
    (project / "package.json").write_text(
        json.dumps({"name": "root", "workspaces": ["packages/*", "/outside"]}),
        encoding="utf-8",
    )
    (project / "tsconfig.json").write_text(
        "{\n"
        "  // comments and trailing commas must stay JSONC-safe\n"
        '  "compilerOptions": {"note": ", }"},\n'
        '  "references": [{"path": "packages/app"},],\n'
        "}\n",
        encoding="utf-8",
    )
    app = project / "packages" / "app"
    app.mkdir(parents=True)
    (app / "package.json").write_text(json.dumps({"name": "@fixture/app"}), encoding="utf-8")
    (app / "tsconfig.json").write_text(json.dumps({"compilerOptions": {"paths": {"@/*": ["src/*"]}}}), encoding="utf-8")
    svc = project / "svc"
    svc.mkdir()
    (project / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion><artifactId>root</artifactId>"
        "<modules><module>svc</module></modules></project>",
        encoding="utf-8",
    )
    (svc / "pom.xml").write_text(
        "<project><modelVersion>4.0.0</modelVersion><artifactId>svc</artifactId></project>",
        encoding="utf-8",
    )
    gradle = project / "gradleapp"
    gradle.mkdir()
    (project / "settings.gradle").write_text("include ':gradleapp'\n", encoding="utf-8")
    (project / "build.gradle").write_text("tasks.register('testAll')\n", encoding="utf-8")

    result = inspect_project({"path": "repo"}, workspace)
    payload = result["payload"]
    parses = {row["path"]: row["parse_error"] for row in payload["manifests"]}
    assert parses["repo/tsconfig.json"] == ""
    edge_kinds = {item["kind"] for item in payload["build_edges"]}
    assert {"workspace_member", "typescript_reference", "maven_module", "gradle_subproject"} <= edge_kinds

    observation = _observation("project_build_graph", result, "repair.project.inspect")
    assets, coverage, signals, relations, _delivery, handled = dispatch_capability_result(
        "project_build_graph",
        payload,
        observation,
    )
    assert handled is True
    assert {"build_manifest", "build_project", "build_command"} <= {
        item.asset_type for item in assets
    }
    assert {"workspace_member", "typescript_reference", "maven_module"} <= {
        item.relation_type for item in relations
    }
    assert {"project_build_graph", "project_test_graph", "project_workspace_graph"} <= {
        item.surface for item in coverage
    }
    assert any(item.signal_type == "project_build_test_graph" for item in signals)


def test_telemetry_tail_is_incremental_and_socket_capture_normalizes(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    log = workspace / "eve.jsonl"
    alert = {
        "event_type": "alert",
        "src_ip": "10.0.0.2",
        "dest_ip": "10.0.0.3",
        "proto": "TCP",
        "alert": {"signature": "fixture alert", "category": "test", "severity": 2},
    }
    log.write_text(json.dumps(alert) + "\n", encoding="utf-8")
    first = tail_adversarial_telemetry({"path": "eve.jsonl"}, workspace)
    assert first["payload"]["event_count"] == 1
    assert first["payload"]["cursor"]["offset"] == log.stat().st_size
    with log.open("a", encoding="utf-8") as stream:
        stream.write(
            json.dumps(
                {
                    "event_type": "alert",
                    "src_ip": "10.0.0.9",
                    "dest_ip": "10.0.0.3",
                    "alert": {"signature": "second alert"},
                }
            )
            + "\n"
        )
    second = tail_adversarial_telemetry(
        {"path": "eve.jsonl", "offset": first["payload"]["cursor"]["offset"]},
        workspace,
    )
    assert second["payload"]["event_count"] == 1
    assert second["payload"]["detection_alerts"][0]["signature"] == "second alert"
    assert second["payload"]["source_mode"] == "file_tail"

    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("Unix sockets unavailable")
    sock_path = workspace / "telemetry.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    server.listen(1)

    def serve() -> None:
        connection, _peer = server.accept()
        connection.sendall(
            (
                json.dumps({"_path": "notice", "note": "fixture notice", "id.orig_h": "10.0.0.4", "id.resp_h": "10.0.0.5"})
                + "\n"
            ).encode("utf-8")
        )
        connection.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        captured = capture_unix_telemetry_socket(
            {"socket_path": "telemetry.sock", "timeout_seconds": 2},
            workspace,
        )
    finally:
        thread.join(timeout=3)
        server.close()
    assert captured["status"] == "ok"
    assert captured["payload"]["source_mode"] == "unix_socket"
    assert captured["payload"]["connectors"] == {"zeek": 1}
    assert captured["payload"]["detection_alerts"][0]["signature"] == "fixture notice"


def test_telemetry_tail_preserves_partial_lines_and_bounded_chunks(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    log = workspace / "stream.jsonl"
    first_line = json.dumps({"provider": "generic", "action": "one", "pad": "a" * 360}) + "\n"
    second_line = json.dumps({"provider": "generic", "action": "two", "pad": "b" * 360}) + "\n"
    partial = '{"provider":"generic","action":"three","pad":"unfinished"}'
    log.write_text(first_line + second_line + partial[:37], encoding="utf-8")

    first = tail_adversarial_telemetry(
        {"path": "stream.jsonl", "offset": 0, "max_bytes": 1024},
        workspace,
    )
    assert first["payload"]["event_count"] == 2
    assert first["payload"]["cursor"]["pending_partial_bytes"] == 37
    cursor = first["payload"]["cursor"]["offset"]
    with log.open("a", encoding="utf-8") as stream:
        stream.write(partial[37:] + "\n")
    second = tail_adversarial_telemetry(
        {"path": "stream.jsonl", "offset": cursor, "max_bytes": 1024},
        workspace,
    )
    assert second["payload"]["event_count"] == 1
    assert second["payload"]["cursor"]["offset"] == log.stat().st_size
    assert second["payload"]["cursor"]["pending_partial_bytes"] == 0

    bounded = workspace / "bounded.jsonl"
    bounded.write_text(
        "".join(
            json.dumps({"provider": "generic", "action": f"line-{index}", "pad": "x" * 220}) + "\n"
            for index in range(8)
        ),
        encoding="utf-8",
    )
    offset = 0
    total_events = 0
    for _ in range(12):
        page = tail_adversarial_telemetry(
            {"path": "bounded.jsonl", "offset": offset, "max_bytes": 1024},
            workspace,
        )
        next_offset = page["payload"]["cursor"]["offset"]
        total_events += int(page["payload"]["event_count"])
        assert next_offset > offset
        offset = next_offset
        if offset == bounded.stat().st_size:
            break
    assert total_events == 8
    assert offset == bounded.stat().st_size

    initial_tail = tail_adversarial_telemetry(
        {"path": "bounded.jsonl", "max_bytes": 1024},
        workspace,
    )
    assert initial_tail["status"] == "ok"
    assert initial_tail["payload"]["event_count"] >= 1
    assert initial_tail["payload"]["cursor"]["offset"] == bounded.stat().st_size


def test_loopback_callback_listener_is_one_shot_hashed_and_cleaned(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    pack = build_adversarial_live_pack(
        workspace,
        process_runner=LocalProcessRunner(timeout_seconds=10),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
    )
    handler = pack.capability_handlers["adversarial.callback.listener"][
        CapabilityProviderKind.NATIVE_PROCESS
    ]
    task = TaskSpec(task_id="callback-fixture", objective="test callback", task_type="general")
    started = handler(
        {"operation": "start", "listener_id": "fixture", "accept_timeout_seconds": 5},
        task,
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    assert started["status"] == "ok"
    port = started["payload"]["port"]
    assert 0 < port < 65536
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(b"callback-fixture-payload")
    waited = handler(
        {"operation": "wait", "listener_id": "fixture", "wait_seconds": 3},
        task,
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    assert waited["payload"]["received"]["bytes"] == len(b"callback-fixture-payload")
    assert len(waited["payload"]["received"]["sha256"]) == 64
    stopped = handler(
        {"operation": "stop", "listener_id": "fixture"},
        task,
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    assert stopped["status"] == "ok"
    assert stopped["payload"]["running"] is False
    pack.cleanup()

    observation = _observation("adversarial_callback", waited, "adversarial.callback.listener")
    assets, coverage, signals, relations, _delivery, handled = dispatch_capability_result(
        "adversarial_callback",
        waited["payload"],
        observation,
    )
    assert handled is True
    assert {"callback_listener", "callback_payload"} <= {item.asset_type for item in assets}
    assert any(item.relation_type == "received_callback" for item in relations)
    assert any(item.signal_type == "adversarial_callback_state" for item in signals)


def test_ssh_tunnel_provider_has_baseline_stop_restoration_and_pivot_relation(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    known_hosts = workspace / "known_hosts"
    known_hosts.write_text("pivot.test ssh-ed25519 fixture\n", encoding="utf-8")
    identity = workspace / "id_ed25519"
    identity.write_text("fixture\n", encoding="utf-8")

    class Session:
        def __init__(self):
            self.alive = True
            self.closed = False

        def receive(self, timeout_seconds=None):
            del timeout_seconds
            return b""

        def close(self):
            self.closed = True
            self.alive = False

    class TunnelRunner:
        def __init__(self):
            self.session = Session()
            self.argv: list[str] = []
            self.probe_argv: list[list[str]] = []

        def open_process(self, argv, **kwargs):
            del kwargs
            self.argv = [str(item) for item in argv]
            return self.session

        def run(self, argv, **kwargs):
            del kwargs
            self.probe_argv.append([str(item) for item in argv])
            return ProcessResult(exit_code=0, stdout="NETSEC_TUNNEL_LISTENING\n", stderr="")

    runner = TunnelRunner()
    pack = build_network_tunnel_pack(
        workspace,
        process_runner=runner,
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
    )
    handler = pack.capability_handlers["network.tunnel.forward"][
        CapabilityProviderKind.NATIVE_PROCESS
    ]
    task = TaskSpec(task_id="tunnel-fixture", objective="pivot", task_type="general")
    common = {
        "target": "target.test:8080",
        "local_port": 18080,
        "pivot": "operator@pivot.test",
        "known_hosts_file": "known_hosts",
        "identity_file": "id_ed25519",
        "identities_only": True,
        "proxy_jump": "bastion.test:22",
    }
    baseline = handler({"operation": "status", **common}, task, CapabilityProviderKind.NATIVE_PROCESS)
    assert baseline["payload"]["running"] is False
    started = handler({"operation": "start", **common}, task, CapabilityProviderKind.NATIVE_PROCESS)
    assert started["payload"]["running"] is True
    assert started["payload"]["listener_verified"] is True
    assert "127.0.0.1:18080:target.test:8080" in runner.argv
    assert "UserKnownHostsFile=known_hosts" in runner.argv
    assert "IdentitiesOnly=yes" in runner.argv
    assert "-J" in runner.argv and "bastion.test:22" in runner.argv
    assert runner.probe_argv

    observation = _observation("network_tunnel", started, "network.tunnel.forward")
    assets, coverage, signals, relations, _delivery, handled = dispatch_capability_result(
        "network_tunnel",
        started["payload"],
        observation,
    )
    assert handled is True
    assert {item.asset_type for item in assets} == {
        "network_tunnel",
        "network_endpoint",
    }
    assert any(item.relation_type == "forwards_to" for item in relations)
    assert any(item.surface == "network_pivot" for item in coverage)
    assert next(item for item in coverage if item.surface == "network_pivot").state == "observed"
    assert any(item.signal_type == "network_tunnel_state" for item in signals)

    stopped = handler({"operation": "stop", **common}, task, CapabilityProviderKind.NATIVE_PROCESS)
    assert stopped["status"] == "ok"
    assert stopped["payload"]["running"] is False
    assert stopped["payload"]["listener_verified"] is False
    assert runner.session.closed is True
    readback = handler({"operation": "status", **common}, task, CapabilityProviderKind.NATIVE_PROCESS)
    assert readback["payload"]["running"] is False
    assert readback["payload"]["restoration_state"] == baseline["payload"]["restoration_state"]
    pack.cleanup()


def test_ssh_tunnel_start_fails_closed_when_loopback_listener_is_absent(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "known_hosts").write_text("pivot.test ssh-ed25519 fixture\n", encoding="utf-8")

    class Session:
        alive = True
        closed = False

        def receive(self, timeout_seconds=None):
            del timeout_seconds
            return b""

        def close(self):
            self.closed = True
            self.alive = False

    class FailingProbeRunner:
        def __init__(self):
            self.session = Session()

        def open_process(self, argv, **kwargs):
            del argv, kwargs
            return self.session

        def run(self, argv, **kwargs):
            del argv, kwargs
            return ProcessResult(exit_code=1, stdout="", stderr="listener absent")

    runner = FailingProbeRunner()
    pack = build_network_tunnel_pack(
        workspace,
        process_runner=runner,
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
    )
    handler = pack.capability_handlers["network.tunnel.forward"][
        CapabilityProviderKind.NATIVE_PROCESS
    ]
    task = TaskSpec(task_id="tunnel-failure", objective="pivot", task_type="general")
    result = handler(
        {
            "operation": "start",
            "target": "target.test:8080",
            "local_port": 18081,
            "pivot": "operator@pivot.test",
            "known_hosts_file": "known_hosts",
        },
        task,
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    assert result["status"] == "error"
    assert result["payload"]["listener_verified"] is False
    assert result["payload"]["verification_method"] == "listener_not_observed"
    assert runner.session.closed is True
    readback = handler(
        {
            "operation": "status",
            "target": "target.test:8080",
            "local_port": 18081,
            "pivot": "operator@pivot.test",
            "known_hosts_file": "known_hosts",
        },
        task,
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    assert readback["payload"]["running"] is False
    pack.cleanup()


def test_w3_capabilities_are_registered_with_output_kinds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path / "w3-registry-fixture")
    required = {
        "reverse.ghidra.decompile",
        "mobile.apk.decompile",
        "pwn.libc.inspect",
        "vuln.semgrep.scan",
        "vuln.afl.fuzz",
        "adversarial.telemetry.tail",
        "adversarial.telemetry.socket",
        "adversarial.callback.listener",
        "network.tunnel.forward",
    }
    task = TaskSpec(
        task_id="w3-registry-fixture",
        objective="registry fixture",
        task_type="general",
        capability_packs=(
            "reverse-depth",
            "vulnerability-active",
            "adversarial-live",
            "network-pivot",
        ),
        capability_ids=tuple(sorted(required)),
    )
    installed = {
        descriptor.capability_id: descriptor
        for descriptor in registry.capabilities_for_task(task, include_hidden=True)
    }
    assert required <= set(installed)
    assert required <= set(CAPABILITY_OUTPUT_KINDS)
    tunnel = installed["network.tunnel.forward"]
    assert tunnel.scope_type == "network"
    assert tunnel.requires_scope is True
    assert tunnel.supports_cleanup is True
    assert tunnel.effect_class is EffectClass.EXTERNAL_SIDE_EFFECT
    fuzz = installed["vuln.afl.fuzz"]
    assert fuzz.scope_type == "workspace"
    assert fuzz.supports_cleanup is True
    assert fuzz.effect_class is EffectClass.EXTERNAL_SIDE_EFFECT
    assert installed["vuln.semgrep.scan"].effect_class is EffectClass.READ_ONLY
    callback = installed["adversarial.callback.listener"]
    assert callback.supports_cleanup is True
    assert callback.metadata["implicit_session"] is True

    monkeypatch.setattr("agent.runtime.capabilities.shutil.which", lambda _name: None)
    environment = ExecutionEnvironmentSpec(
        environment_id="w3-local-preflight",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        supports_long_running_process=True,
    )
    preflight = {
        item.capability_id: item for item in registry.preflight(task, environment)
    }
    for capability_id in (
        "reverse.ghidra.decompile",
        "mobile.apk.decompile",
        "pwn.libc.inspect",
        "vuln.semgrep.scan",
        "vuln.afl.fuzz",
        "network.tunnel.forward",
    ):
        item = preflight[capability_id]
        assert item.status == "unavailable", capability_id
        assert any(dependency.kind == "binary" for dependency in item.dependencies)
    registry.cleanup_runtime()

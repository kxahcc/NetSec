from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_control_plane.runtime_v3_bundle import default_capability_packs  # noqa: E402


RUNTIME = ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "runtime_v3"
CONTROL = ROOT / "services" / "api" / "netsec_control_plane"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def test_task_type_never_selects_a_different_capability_catalog() -> None:
    expected = default_capability_packs()
    assert expected == (
        "web-api",
        "exec-whitebox",
        "crypto",
        "binary-re",
        "forensics",
        "host-ad",
    )


def test_kernel_does_not_import_legacy_host_worker_or_benchmark_modules() -> None:
    imports = _imports(RUNTIME / "kernel.py")
    forbidden = {
        "netsec_agent_framework.host_target_loop",
        "netsec_agent_framework.host_target_context",
        "netsec_control_plane.agent_worker_runner",
        "netsec_control_plane.host_target_worker",
        "netsec_control_plane.runner_helpers",
        "netsec_control_plane.runner_tool_mixins",
    }
    assert imports.isdisjoint(forbidden)


def test_core_runtime_contains_no_benchmark_or_target_specific_branches() -> None:
    forbidden = ("dvwa", "cve-bench", "cve-202", "127.0.0.1:9100")
    violations: list[tuple[str, str]] = []
    for path in RUNTIME.glob("*.py"):
        source = path.read_text(encoding="utf-8").casefold()
        for token in forbidden:
            if token in source:
                violations.append((path.name, token))
    assert violations == []


def test_v3_product_has_no_legacy_worker_or_compat_execution_surface() -> None:
    assert not (CONTROL / "runtime_v3_tool_bridge.py").exists()
    route = (CONTROL / "route_runtime_v3.py").read_text(encoding="utf-8")
    assert "/compat/" not in route
    assert "runtime_v3_compat" not in route


def test_v2_summary_code_payload_writers_stay_retired() -> None:
    producers = [
        path.name
        for path in CONTROL.glob("*.py")
        if '"summary_code":' in path.read_text(encoding="utf-8")
    ]
    assert producers == []


def test_model_provider_routes_do_not_import_the_legacy_worker_runner() -> None:
    imports = _imports(CONTROL / "route_model_provider.py")
    assert "netsec_control_plane.agent_worker_runner" not in imports
    assert ".agent_worker_runner" not in imports


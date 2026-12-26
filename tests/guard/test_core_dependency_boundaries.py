from __future__ import annotations

import ast
import os
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CORE_DIRS = tuple(
    ROOT / "agent" / name
    for name in ("kernel", "harness", "runtime", "verification")
)
PROVIDER_DIR = ROOT / "agent" / "providers"
FORBIDDEN_MODULES = (
    "agent.tools",
    "fastapi",
    "starlette",
    "sqlalchemy",
    "uvicorn",
    "litellm",
    "playwright",
    "docker",
    "paramiko",
    "langchain_core",
    "langchain_experimental",
    "langgraph",
    "markitdown",
    "pdfplumber",
    "boto3",
    "neo4j",
    "opensearchpy",
)


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def _forbidden(module: str) -> bool:
    return any(
        module == item or module.startswith(item + ".")
        for item in FORBIDDEN_MODULES
    )


def test_core_runtime_does_not_import_concrete_tools_or_optional_stacks() -> None:
    offenders: list[str] = []
    for base in CORE_DIRS:
        for path in base.rglob("*.py"):
            for module in _imports(path):
                if _forbidden(module):
                    offenders.append(f"{path.relative_to(ROOT)}: {module}")
    assert offenders == []


def test_core_providers_never_import_concrete_tool_packs() -> None:
    offenders: list[str] = []
    for path in PROVIDER_DIR.rglob("*.py"):
        for module in _imports(path):
            if module == "agent.tools" or module.startswith("agent.tools."):
                offenders.append(f"{path.relative_to(ROOT)}: {module}")
    assert offenders == []


def test_runtime_facade_is_lazy_and_core_exports_need_no_optional_stack() -> None:
    script = """
import sys
import agent.runtime as runtime
assert not any(name == "agent.tools" or name.startswith("agent.tools.") for name in sys.modules), "runtime facade eagerly imported agent.tools"
from agent.runtime import (
    AgentKernel,
    CapabilityRegistry,
    EvidenceLedger,
    RuntimeV3ContextBuilder,
    ToolRuntime,
)
from agent.providers.model_tools import NativeToolCatalog, native_action_tools
blocked = ("agent.tools", "fastapi", "litellm", "playwright", "langgraph", "markitdown")
assert not any(any(name == item or name.startswith(item + ".") for item in blocked) for name in sys.modules)
assert (
    AgentKernel is not None
    and RuntimeV3ContextBuilder is not None
    and EvidenceLedger is not None
    and ToolRuntime is not None
    and CapabilityRegistry is not None
    and NativeToolCatalog is not None
    and native_action_tools is not None
)
"""
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(ROOT),
            str(ROOT / "packages" / "contracts"),
            str(ROOT / "services" / "control_plane"),
            str(ROOT / "services" / "execution"),
            str(ROOT / "services" / "knowledge"),
            str(ROOT / "services" / "skills"),
            str(ROOT / "services" / "web_intel"),
            env.get("PYTHONPATH", ""),
        ]
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout


def test_pyproject_exposes_optional_runtime_install_groups() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    extras = data["project"]["optional-dependencies"]
    assert set(extras) >= {
        "control-plane",
        "model-litellm",
        "browser",
        "knowledge",
        "capabilities",
        "dev",
    }
    assert all(extras[name] for name in extras)


def test_control_plane_app_builds_without_optional_stacks(tmp_path: Path) -> None:
    script = f"""
import builtins
from pathlib import Path

blocked = {{
    "langchain_core", "langchain_experimental", "langgraph", "litellm",
    "playwright", "markitdown", "pdfplumber", "pypdf", "neo4j",
    "opensearchpy", "boto3", "sklearn", "rank_bm25",
}}
original_import = builtins.__import__
def guarded_import(name, *args, **kwargs):
    if name.split(".")[0] in blocked:
        raise ImportError(name)
    return original_import(name, *args, **kwargs)
builtins.__import__ = guarded_import

from netsec_control_plane.app import create_app
from netsec_control_plane.server import ServerSettings

root = Path({str(tmp_path)!r})
settings = ServerSettings(
    runtime_v3_database_path=str(root / "runtime.sqlite3"),
    runtime_v3_artifact_directory=str(root / "artifacts"),
    runtime_v3_workspace_directory=str(root / "workspaces"),
    runtime_v3_package_directory=str(root / "packages"),
    runtime_v3_project_materials_directory=str(root / "materials"),
    runtime_v3_memory_enabled=False,
    runtime_v3_auto_recover=False,
    knowledge_inbox_path=str(root / "inbox"),
    knowledge_inbox_manifest_path=str(root / "inbox.json"),
    system_config_path=str(root / "system.json"),
    system_secret_path=str(root / "system.env"),
    model_config_path=str(root / "model.json"),
    model_secret_path=str(root / "model.env"),
    auth_secret_path=str(root / "auth.key"),
    auth_audit_path=str(root / "auth.jsonl"),
)
app = create_app(settings=settings, enable_background_services=False)
assert app.title == "NetSec Runtime V3 Control Plane"
"""
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(ROOT),
            str(ROOT / "packages" / "contracts"),
            str(ROOT / "services" / "control_plane"),
            str(ROOT / "services" / "execution"),
            str(ROOT / "services" / "knowledge"),
            str(ROOT / "services" / "skills"),
            str(ROOT / "services" / "web_intel"),
            env.get("PYTHONPATH", ""),
        ]
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout


def test_headless_cli_imports_without_optional_runtime_stacks() -> None:
    script = """
import builtins
blocked = {
    "fastapi", "sqlalchemy", "langchain_core", "langchain_experimental",
    "langgraph", "litellm", "playwright", "markitdown", "pdfplumber",
    "pypdf", "neo4j", "opensearchpy", "boto3", "sklearn", "rank_bm25",
}
original_import = builtins.__import__
def guarded_import(name, *args, **kwargs):
    if name.split(".")[0] in blocked:
        raise ImportError(name)
    return original_import(name, *args, **kwargs)
builtins.__import__ = guarded_import
from netsec_runtime_v3_cli.cli import build_parser
assert build_parser().prog == "netsec"
"""
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(ROOT),
            str(ROOT / "packages" / "contracts"),
            str(ROOT / "services" / "cli"),
            str(ROOT / "services" / "execution"),
            str(ROOT / "services" / "knowledge"),
            str(ROOT / "services" / "skills"),
            str(ROOT / "services" / "web_intel"),
            env.get("PYTHONPATH", ""),
        ]
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout

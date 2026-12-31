from __future__ import annotations

import tomllib
from pathlib import Path

from agent import __version__ as agent_version
from netsec_control_plane.app import PRODUCT_VERSION
from netsec_control_plane.mcp_probe import MCP_CLIENT_VERSION
from netsec_runtime_v3_contracts import discover_project_root


ROOT = Path(__file__).resolve().parents[2]
DISTRIBUTIONS = {
    "netsec-runtime-v3-core": ROOT / "packages" / "runtime-core",
    "netsec-runtime-v3-capabilities": ROOT / "packages" / "capabilities",
    "netsec-runtime-v3-execution": ROOT / "packages" / "execution",
    "netsec-web-intel-service": ROOT / "packages" / "web-intel",
    "netsec-skill-service": ROOT / "packages" / "skills",
    "netsec-knowledge-service": ROOT / "packages" / "knowledge",
    "netsec-control-plane": ROOT / "packages" / "control-plane",
    "netsec-runtime-v3-cli": ROOT / "packages" / "cli",
}


def _project(name: str) -> dict:
    path = DISTRIBUTIONS[name] / "pyproject.toml"
    return tomllib.loads(path.read_text(encoding="utf-8"))


def test_release_version_is_aligned_across_root_and_distribution_units() -> None:
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    root_project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert version == "3.1.5"
    assert root_project["project"]["version"] == version
    assert agent_version == version
    assert PRODUCT_VERSION == version
    assert MCP_CLIENT_VERSION == version
    assert discover_project_root(ROOT / "agent" / "__init__.py") == ROOT.resolve()
    for name in DISTRIBUTIONS:
        project = _project(name)["project"]
        assert project["version"] == version, name
        for dependency in project.get("dependencies", ()):
            if dependency.startswith("netsec-"):
                assert dependency.endswith(f"=={version}"), (name, dependency)


def test_distribution_units_have_non_overlapping_package_ownership() -> None:
    owners: dict[str, str] = {}
    for name in DISTRIBUTIONS:
        project = _project(name)
        for package in project["tool"]["setuptools"]["packages"]:
            assert package not in owners, f"{package}: {owners.get(package)} and {name}"
            owners[package] = name

    assert owners["agent.kernel"] == "netsec-runtime-v3-core"
    assert owners["agent.harness"] == "netsec-runtime-v3-core"
    assert owners["agent.runtime"] == "netsec-runtime-v3-core"
    assert owners["agent.tools"] == "netsec-runtime-v3-capabilities"
    assert owners["netsec_control_plane"] == "netsec-control-plane"
    assert owners["netsec_knowledge_service"] == "netsec-knowledge-service"
    assert owners["netsec_runtime_v3_cli"] == "netsec-runtime-v3-cli"


def test_core_distribution_stays_minimal_and_services_depend_downward() -> None:
    core = _project("netsec-runtime-v3-core")["project"]
    assert core["dependencies"] == ["pydantic>=2", "PyYAML>=6"]
    assert "agent.tools" not in _project("netsec-runtime-v3-core")["tool"]["setuptools"]["packages"]
    assert not (ROOT / "agent" / "tools" / "tool_runtime.py").exists()
    assert not (ROOT / "agent" / "tools" / "capabilities.py").exists()
    assert not (ROOT / "agent" / "tools" / "model_tools.py").exists()
    assert (ROOT / "agent" / "runtime" / "tool_runtime.py").is_file()
    assert (ROOT / "agent" / "runtime" / "capabilities.py").is_file()
    assert (ROOT / "agent" / "providers" / "model_tools.py").is_file()

    capabilities = _project("netsec-runtime-v3-capabilities")["project"]
    assert "netsec-runtime-v3-core==3.1.5" in capabilities["dependencies"]
    assert "tree-sitter-language-pack>=0.10.0" in capabilities["optional-dependencies"]["parsers"]

    core_data = _project("netsec-runtime-v3-core")["tool"]["setuptools"]["data-files"]
    assert set(core_data["configs/runtime-v3"]) == {
        "../../configs/runtime-v3/adapters.yaml",
        "../../configs/runtime-v3/control-plane.yaml",
        "../../configs/runtime-v3/defaults.yaml",
        "../../configs/runtime-v3/domain-agents.yaml",
        "../../configs/runtime-v3/environment-profiles.yaml",
        "../../configs/runtime-v3/external-tools.yaml",
        "../../configs/runtime-v3/presets.yaml",
    }
    assert set(core_data["configs/shared"]) == {
        "../../configs/shared/model-pricing.json",
        "../../configs/shared/provider-probes.yaml",
    }

    control = _project("netsec-control-plane")["project"]
    for dependency in (
        "netsec-runtime-v3-core==3.1.5",
        "netsec-runtime-v3-capabilities==3.1.5",
        "netsec-runtime-v3-execution==3.1.5",
        "netsec-web-intel-service==3.1.5",
        "netsec-skill-service==3.1.5",
        "netsec-knowledge-service==3.1.5",
        "cryptography>=42.0.0",
        "fastapi==0.139.2",
        "SQLAlchemy>=2.0.0",
        "tenacity>=9.1.2",
    ):
        assert dependency in control["dependencies"]

    control_data = _project("netsec-control-plane")["tool"]["setuptools"]["data-files"]
    assert "../../apps/web/dist/index.html" in control_data["apps/web/dist"]
    assert "../../apps/web/dist/assets/*" in control_data["apps/web/dist/assets"]

    cli = _project("netsec-runtime-v3-cli")
    assert cli["project"]["scripts"]["netsec"] == "netsec_runtime_v3_cli.cli:main"
    assert "netsec-runtime-v3-core==3.1.5" in cli["project"]["dependencies"]
    assert "netsec-runtime-v3-capabilities==3.1.5" in cli["project"]["dependencies"]


def test_knowledge_and_external_tool_profiles_remain_optional() -> None:
    knowledge = _project("netsec-knowledge-service")["project"]
    assert "SQLAlchemy>=2.0.0" in knowledge["dependencies"]
    assert "rank-bm25>=0.2.2" in knowledge["optional-dependencies"]["semantic"]
    assert "neo4j>=5.28.0" in knowledge["optional-dependencies"]["external"]
    assert not any("langchain" in item for item in knowledge["dependencies"])

    capabilities = _project("netsec-runtime-v3-capabilities")["project"]
    optional = capabilities["optional-dependencies"]
    assert "z3-solver>=4.13" in optional["solvers"]
    assert "mcp>=1.27.1" in optional["external"]

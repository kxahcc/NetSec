from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CLI_PACKAGE = ROOT / "services" / "runtime-v3-cli"


def _cli_module():
    sys.path.insert(0, str(CLI_PACKAGE))
    spec = importlib.util.spec_from_file_location(
        "netsec_runtime_v3_cli.cli",
        CLI_PACKAGE / "netsec_runtime_v3_cli" / "cli.py",
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_requires_task_argument_and_maps_config_errors() -> None:
    cli = _cli_module()
    assert cli.main(["run"]) == 2
    assert cli.main(["run", "--task", "missing.yaml"]) == 2


def test_project_exposes_headless_netsec_entrypoint_and_container_asset() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    dockerfile = ROOT / "deploy" / "runtime-v3" / "Dockerfile"

    assert 'netsec = "netsec_runtime_v3_cli.cli:main"' in pyproject
    assert '"pydantic>=2"' in pyproject
    assert '"PyYAML>=6"' in pyproject
    assert '"netsec_agent_framework.runtime_v3"' in pyproject
    assert 'services/agent-framework/netsec_agent_framework/runtime_v3' in pyproject
    assert dockerfile.is_file()
    assert "netsec run --task" in dockerfile.read_text(encoding="utf-8")
    assert (ROOT / "tests" / "fixtures" / "runtime_v3_headless_container.yaml").is_file()

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    EffectClass,
    ModelVisibleContext,
    TaskSpec,
    CapabilityDescriptor,
)


def test_runtime_v3_defaults_are_sqlite_and_knowledge_light() -> None:
    config = yaml.safe_load(
        (ROOT / "configs" / "runtime-v3.defaults.yaml").read_text(encoding="utf-8")
    )

    assert config["runtime"]["database"]["backend"] == "sqlite"
    assert config["runtime"]["knowledge"]["enabled"] is False
    assert config["runtime"]["knowledge"]["auto_search"] is False
    assert config["runtime"]["knowledge"]["embedding"]["enabled"] is False
    assert config["runtime"]["knowledge"]["reranker"]["enabled"] is False
    assert config["runtime"]["knowledge"]["search_index"]["enabled"] is False
    assert config["runtime"]["knowledge"]["graph"]["enabled"] is False
    assert config["runtime"]["storage"]["package_retention_count"] == 5
    assert config["runtime"]["capabilities"]["provision_mode"] == "system_first"


def test_task_and_capability_contract_are_declarative() -> None:
    task = TaskSpec(
        task_id="task-1",
        objective="Recover the flag and submit it.",
        task_type="ctf",
        capability_packs=("shell", "files", "web"),
    )
    capability = CapabilityDescriptor(
        capability_id="web.http_probe",
        domains=("web", "api"),
        description="Issue an authorized HTTP request.",
        input_schema={"url": {"type": "string"}},
        effect_class=EffectClass.READ_ONLY,
    )

    assert task.task_type == "ctf"
    assert capability.provider == "native"
    assert capability.effect_class == EffectClass.READ_ONLY


def test_action_shapes_fail_closed() -> None:
    with pytest.raises(ValueError, match="tool action requires tool_id"):
        AgentAction(kind=ActionKind.TOOL)
    with pytest.raises(ValueError, match="submit_solution action requires solution"):
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION)


def test_model_context_rejects_internal_control_keys_but_not_prose() -> None:
    ModelVisibleContext(
        run_id="run-1",
        step=1,
        objective="Find the issue.",
        latest_observations=(
            {"summary": "The application has no report_fields in its response."},
        ),
    )

    with pytest.raises(ValueError, match="obligation_id"):
        ModelVisibleContext(
            run_id="run-1",
            step=1,
            objective="Find the issue.",
            latest_observations=({"obligation_id": "internal-1"},),
        )


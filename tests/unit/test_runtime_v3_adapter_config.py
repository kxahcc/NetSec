from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.runtime_v3_adapters import (  # noqa: E402
    ReloadingAdapterRegistry,
    load_adapter_registry,
    load_runtime_adapter_registry,
)


def test_checked_in_adapter_catalog_loads_without_core_code_changes() -> None:
    registry = load_adapter_registry(ROOT / "configs" / "runtime-v3" / "adapters.yaml")

    with pytest.raises(KeyError):
        registry.compile("not-configured", task_id="task-missing")


def test_declarative_ctf_adapter_is_loaded_from_yaml(tmp_path: Path) -> None:
    config = tmp_path / "adapters.yaml"
    config.write_text(
        "schema_version: netsec.runtime_v3_adapters/1\n"
        "adapters:\n"
        "  - adapter_id: fixture-ctf\n"
        "    task_type: ctf\n"
        "    objective: Recover the flag.\n"
        "    target: https://target.test/challenge\n"
        "    capability_packs: [web-api, exec-whitebox]\n"
        "    outcome_contract:\n"
        "      outcome_id: outcome-fixture\n"
        "      kind: ctf\n"
        "      evaluator_required: true\n"
        "    evaluator:\n"
        "      evaluator_id: fixture-oracle\n"
        "      submission:\n"
        "        url: https://oracle.test/submit\n"
        "        body_template:\n"
        "          flag: '{{solution}}'\n"
        "      response: {}\n"
        "      scope_targets: [https://oracle.test/submit]\n"
        "    termination:\n"
        "      mode: evaluator\n",
        encoding="utf-8",
    )

    registry = load_adapter_registry(config)
    task = registry.compile("fixture-ctf", task_id="task-1")

    assert task.adapter_id == "fixture-ctf"
    assert task.task_type == "ctf"
    assert task.outcome_contract is not None
    assert task.outcome_contract.evaluator_required is True


def test_duplicate_adapter_ids_fail_closed(tmp_path: Path) -> None:
    config = tmp_path / "adapters.yaml"
    spec = (
        "    - adapter_id: duplicate\n"
        "      task_type: web\n"
        "      objective: Inspect a target.\n"
        "      outcome_contract:\n"
        "        outcome_id: outcome-duplicate\n"
        "        kind: web\n"
    )
    config.write_text(
        "schema_version: netsec.runtime_v3_adapters/1\n"
        "adapters:\n"
        + spec
        + spec,
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="duplicate runtime v3 adapter"):
        load_adapter_registry(config)


def test_unknown_adapter_or_response_schema_fails_at_config_boundary(
    tmp_path: Path,
) -> None:
    config = tmp_path / "adapters.yaml"
    config.write_text(
        "schema_version: netsec.runtime_v3_adapters/1\n"
        "adapters:\n"
        "  - adapter_id: schema-fixture\n"
        "    task_type: ctf\n"
        "    objective: Invalid evaluator schema.\n"
        "    outcome_contract:\n"
        "      outcome_id: schema-outcome\n"
        "      kind: ctf\n"
        "      evaluator_required: true\n"
        "    evaluator:\n"
        "      evaluator_id: schema-oracle\n"
        "      submission:\n"
        "        url: https://oracle.test/submit\n"
        "      response:\n"
        "        unknown_response_field: forbidden\n"
        "      scope_targets: [https://oracle.test]\n"
        "    termination:\n"
        "      mode: evaluator\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="unknown_response_field"):
        load_adapter_registry(config)

    config.write_text(
        config.read_text(encoding="utf-8").replace(
            "netsec.runtime_v3_adapters/1",
            "netsec.runtime_v3_adapters/999",
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported runtime v3 adapter config schema"):
        load_adapter_registry(config)


def _general_adapter(adapter_id: str, objective: str) -> dict[str, object]:
    return {
        "adapter_id": adapter_id,
        "task_type": "general",
        "objective": objective,
        "target_mode": "none",
        "outcome_contract": {
            "outcome_id": f"outcome-{adapter_id}",
            "kind": "open_ended",
            "evaluator_required": False,
        },
    }


def test_operator_adapter_overlay_is_loaded_without_replacing_committed_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_RUNTIME_V3_ADAPTER_CONFIG", raising=False)
    overlay = tmp_path / "adapters.yaml"
    overlay.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_adapters/1",
                "adapters": [_general_adapter("operator-task", "Inspect a task.")],
            }
        ),
        encoding="utf-8",
    )

    registry = load_runtime_adapter_registry(runtime_config_path=overlay)

    assert registry.has("operator-task")


def test_reloading_adapter_registry_applies_operator_edits_atomically(
    tmp_path: Path,
) -> None:
    base = tmp_path / "base.yaml"
    overlay = tmp_path / "overlay.yaml"
    base.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_adapters/1",
                "adapters": [_general_adapter("stable", "Stable task.")],
            }
        ),
        encoding="utf-8",
    )
    overlay.write_text(
        "schema_version: netsec.runtime_v3_adapters/1\nadapters: []\n",
        encoding="utf-8",
    )
    registry = ReloadingAdapterRegistry([base, overlay])
    assert registry.has("stable")
    assert not registry.has("new-task")

    overlay.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_adapters/1",
                "adapters": [_general_adapter("new-task", "New task.")],
            }
        ),
        encoding="utf-8",
    )

    assert registry.has("new-task")
    assert registry.spec("stable").objective == "Stable task."

    overlay.write_text("not: [valid", encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        registry.specs()

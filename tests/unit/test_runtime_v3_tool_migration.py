from __future__ import annotations

import sys
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    build_domain_pack_registry,
)
from netsec_control_plane.runtime_v3_tool_bridge import ReviewedToolBridge  # noqa: E402
from netsec_runtime_v3_contracts import TaskSpec  # noqa: E402


class FixtureBrowser:
    def execute(self, operation, arguments):
        del arguments
        return {
            "status": "ok",
            "summary": operation,
            "target": "https://target.test",
            "artifact_bytes": b"",
        }

    def close_all(self) -> None:
        return


def _migration_rows() -> dict[str, object]:
    payload = yaml.safe_load(
        (ROOT / "configs" / "runtime-v3-tool-migration.yaml").read_text(
            encoding="utf-8-sig"
        )
    )
    assert isinstance(payload, dict)
    return payload


def test_every_reviewed_tool_has_exactly_one_v3_disposition() -> None:
    registry = ToolRegistry.from_file(ROOT / "configs" / "tool-registry.yaml")
    all_ids = {tool.id for tool in registry.list(include_hidden=False)}
    bridge = ReviewedToolBridge(
        registry=registry,
        workspace=ROOT / "runtime" / "tmp" / "tool-migration-audit",
    )
    bridged = {
        capability.capability_id.removeprefix("native.")
        for pack in bridge.packs()
        for capability in pack.definition.capabilities
    }
    payload = _migration_rows()
    platform_internal = set(payload.get("platform_internal") or ())
    equivalents = dict(payload.get("v3_equivalent") or {})
    provider_mediated = dict(payload.get("provider_mediated") or {})

    classified = (
        bridged
        | platform_internal
        | set(equivalents)
        | set(provider_mediated)
    )
    classifications = [
        *bridged,
        *platform_internal,
        *equivalents,
        *provider_mediated,
    ]

    assert len(classifications) == len(set(classifications))
    assert all_ids == classified
    assert len(all_ids) == 158
    assert len(bridged) == 101
    assert len(platform_internal) == 31
    assert len(equivalents) == 13
    assert len(provider_mediated) == 13


def test_v3_equivalent_targets_exist_in_the_runtime_catalog() -> None:
    registry = ToolRegistry.from_file(ROOT / "configs" / "tool-registry.yaml")
    bridge = ReviewedToolBridge(
        registry=registry,
        workspace=ROOT / "runtime" / "tmp" / "tool-migration-audit",
    )
    runtime_registry = build_domain_pack_registry(
        workspace=ROOT / "runtime" / "tmp" / "tool-migration-audit",
        browser_driver=FixtureBrowser(),
        extra_packs=bridge.packs(),
    )
    task = TaskSpec(
        task_id="task-tool-migration",
        objective="Inventory all V3 capabilities.",
        task_type="general",
        capability_packs=(
            "web-api",
            "exec-whitebox",
            "crypto",
            "binary-re",
            "forensics",
            "host-ad",
            "reviewed-network",
            "reviewed-web",
            "reviewed-offense",
            "reviewed-credentials",
            "reviewed-host",
            "reviewed-platform",
            "reviewed-analysis",
        ),
    )
    available = {
        capability.capability_id
        for capability in runtime_registry.capabilities_for_task(task)
    }
    payload = _migration_rows()
    referenced = {
        capability_id
        for row in dict(payload.get("v3_equivalent") or {}).values()
        for capability_id in row.get("capabilities", ())
    }

    assert referenced <= available


def test_mutable_inputs_have_explicit_effect_and_cleanup_contracts() -> None:
    registry = ToolRegistry.from_file(ROOT / "configs" / "tool-registry.yaml")
    bridge = ReviewedToolBridge(
        registry=registry,
        workspace=ROOT / "runtime" / "tmp" / "tool-migration-audit",
    )
    runtime_registry = build_domain_pack_registry(
        workspace=ROOT / "runtime" / "tmp" / "tool-migration-audit",
        browser_driver=FixtureBrowser(),
        extra_packs=bridge.packs(),
    )
    task = TaskSpec(
        task_id="task-mutable-effects",
        objective="Audit mutable capability contracts.",
        task_type="general",
        capability_packs=(
            "web-api",
            "exec-whitebox",
            "crypto",
            "binary-re",
            "forensics",
            "host-ad",
            "reviewed-network",
            "reviewed-web",
            "reviewed-offense",
            "reviewed-credentials",
            "reviewed-host",
            "reviewed-platform",
            "reviewed-analysis",
        ),
    )
    capabilities = runtime_registry.capabilities_for_task(task)

    for capability in capabilities:
        if "method" in capability.input_schema:
            assert capability.metadata.get("effect_policy"), capability.capability_id
        if capability.capability_id in {"exec.process.run", "host.process.run"}:
            assert capability.metadata.get("effect_policy"), capability.capability_id
            assert capability.supports_cleanup is True
        if (
            capability.capability_id.startswith("web.browser.")
            and capability.effect_class.value != "read_only"
        ):
            assert capability.supports_cleanup is True


def test_provider_mediated_tools_reference_declared_environment_providers() -> None:
    payload = _migration_rows()
    profiles = yaml.safe_load(
        (ROOT / "configs" / "runtime-v3-environment-profiles.yaml").read_text(
            encoding="utf-8-sig"
        )
    )
    declared = {
        provider
        for profile in dict(profiles.get("profiles") or {}).values()
        for provider in profile.get("available_providers", ())
    }
    referenced = {
        provider
        for row in dict(payload.get("provider_mediated") or {}).values()
        for provider in row.get("providers", ())
    }

    assert referenced <= declared

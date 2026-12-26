from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]

from agent.runtime import build_domain_pack_registry  # noqa: E402
from agent.tools import capability_pack_plugins  # noqa: E402
from agent.tools.capability_pack_plugins import (  # noqa: E402
    CapabilityPackBuildContext,
    load_installed_capability_packs,
)
from agent.tools.capability_packs import CapabilityPack  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
)


def _sample_pack(_context: CapabilityPackBuildContext) -> CapabilityPack:
    def handler(arguments, task, provider) -> dict[str, Any]:
        del task, provider
        return {
            "kind": "plugin_sample",
            "status": "ok",
            "summary": "sample plugin result",
            "payload": {"value": arguments.get("value")},
        }

    return CapabilityPack(
        definition=CapabilityPackDefinition(
            pack_id="sample-plugin-pack",
            domains=("sample", "extension"),
            description="Test extension pack.",
            capabilities=(
                CapabilityDescriptor(
                    capability_id="sample.plugin.echo",
                    domains=("sample", "extension"),
                    description="Echo a value through the public provider contract.",
                    scope_type="none",
                    effect_class=EffectClass.READ_ONLY,
                    provider_chain=(CapabilityProviderKind.INTERNAL_SERVICE,),
                    input_schema={"value": {"type": "string", "required": True}},
                ),
            ),
        ),
        handlers={},
        capability_handlers={
            "sample.plugin.echo": {
                CapabilityProviderKind.INTERNAL_SERVICE: handler,
            }
        },
    )


class _EntryPoint:
    name = "sample"

    def __init__(self, factory: Any) -> None:
        self.factory = factory

    def load(self) -> Any:
        return self.factory


def test_installed_capability_pack_entrypoint_registers_without_core_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        capability_pack_plugins,
        "installed_capability_pack_entry_points",
        lambda: (_EntryPoint(_sample_pack),),
    )
    registry = build_domain_pack_registry(workspace=tmp_path)

    assert "sample-plugin-pack" in registry.installed_pack_ids
    pack = registry.activate_pack("sample-plugin-pack")
    assert pack.definition.capabilities[0].capability_id == "sample.plugin.echo"

    disabled = build_domain_pack_registry(workspace=tmp_path, load_capability_plugins=False)
    assert "sample-plugin-pack" not in disabled.installed_pack_ids


def test_installed_capability_pack_plugin_failure_is_explicit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        capability_pack_plugins,
        "installed_capability_pack_entry_points",
        lambda: (_EntryPoint(lambda _context: ("not-a-pack",)),),
    )
    context = CapabilityPackBuildContext(workspace=tmp_path)

    with pytest.raises(ValueError, match="plugin 'sample' failed"):
        load_installed_capability_packs(context)


def test_installed_plugins_can_be_disabled_by_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETSEC_DISABLE_CAPABILITY_PACK_PLUGINS", "1")
    monkeypatch.setattr(
        capability_pack_plugins,
        "installed_capability_pack_entry_points",
        lambda: (_EntryPoint(_sample_pack),),
    )

    assert load_installed_capability_packs(
        CapabilityPackBuildContext(workspace=tmp_path)
    ) == ()

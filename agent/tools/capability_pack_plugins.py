"""Installed capability-pack entry-point contract and loader."""

from __future__ import annotations

import importlib.metadata
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent.tools.capability_packs import CapabilityPack


CAPABILITY_PACK_ENTRYPOINT_GROUP = "netsec.runtime_v3.capability_packs"
_DISABLE_ENV = "NETSEC_DISABLE_CAPABILITY_PACK_PLUGINS"


@dataclass(frozen=True)
class CapabilityPackBuildContext:
    """Typed services exposed to an installed capability-pack factory.

    Handlers still receive the same ``(arguments, task, provider)`` contract as
    built-in packs. Provider handles in this context are runtime ports, not
    private runtime instances.
    """

    workspace: Path
    http_transport: Any = None
    browser_driver: Any = None
    process_runner: Any = None
    process_provider: Any = None
    workspace_runtime_local: bool = True


def installed_capability_pack_entry_points() -> tuple[Any, ...]:
    entry_points = importlib.metadata.entry_points()
    if hasattr(entry_points, "select"):
        selected = entry_points.select(group=CAPABILITY_PACK_ENTRYPOINT_GROUP)
    else:  # pragma: no cover - Python <3.10 compatibility shape
        selected = entry_points.get(CAPABILITY_PACK_ENTRYPOINT_GROUP, ())
    return tuple(sorted(selected, key=lambda item: str(getattr(item, "name", ""))))


def load_installed_capability_packs(
    context: CapabilityPackBuildContext,
    *,
    enabled: bool = True,
) -> tuple[CapabilityPack, ...]:
    """Load third-party packs from the declared entry-point group.

    A plugin factory receives one :class:`CapabilityPackBuildContext` and must
    return one ``CapabilityPack`` or an iterable of them. Plugin/import errors
    fail closed with the entry-point name so a deployment never silently loses
    an installed extension.
    """

    if not enabled or os.environ.get(_DISABLE_ENV, "").strip().casefold() in {
        "1",
        "true",
        "yes",
    }:
        return ()
    packs: list[CapabilityPack] = []
    for entry_point in installed_capability_pack_entry_points():
        name = str(getattr(entry_point, "name", "<unnamed>"))
        try:
            factory = entry_point.load()
            if not callable(factory):
                raise TypeError("entry point must resolve to a callable factory")
            produced = factory(context)
            if isinstance(produced, CapabilityPack):
                items = (produced,)
            else:
                items = tuple(produced)
            if not all(isinstance(item, CapabilityPack) for item in items):
                raise TypeError("factory must return CapabilityPack instances")
        except Exception as exc:  # noqa: BLE001 - plugin boundary fails closed
            raise ValueError(
                f"capability pack plugin {name!r} failed: {type(exc).__name__}: {exc}"
            ) from exc
        packs.extend(items)
    return tuple(packs)


def plugin_context(
    *,
    workspace: Path,
    http_transport: Any = None,
    browser_driver: Any = None,
    process_runner: Any = None,
    process_provider: Any = None,
    workspace_runtime_local: bool = True,
) -> CapabilityPackBuildContext:
    return CapabilityPackBuildContext(
        workspace=workspace,
        http_transport=http_transport,
        browser_driver=browser_driver,
        process_runner=process_runner,
        process_provider=process_provider,
        workspace_runtime_local=workspace_runtime_local,
    )


__all__ = [
    "CAPABILITY_PACK_ENTRYPOINT_GROUP",
    "CapabilityPackBuildContext",
    "installed_capability_pack_entry_points",
    "load_installed_capability_packs",
    "plugin_context",
]

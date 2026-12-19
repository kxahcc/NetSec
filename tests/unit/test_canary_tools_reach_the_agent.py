"""The canary registry is reachable by the agent, not only by the operator's HTTP routes.

The prompts have always asked the model to prove L4/L5 with "a unique canary/OOB" and
``poc_contract_create`` has always accepted a ``canary_id`` -- but until 2026-09-21 no *tool*
minted one, so the criterion could never pass and every recent run's registry was empty
(measured: 0 canaries in r22, r23, r24, r25 and the DVWA coverage run).  The platform called that
registry "the anti-false-positive core"; a core the agent cannot reach is not one.

Two properties, both read from the product's own files: the tools exist in the registry, and the
host role's catalog can actually reach them (the packaging rule C.67 exists because a tool that
maps to a group no policy names is dropped from every catalog without anything saying so).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane import tool_capabilities as capabilities  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import CANARY_TOOL_IDS  # noqa: E402

TOOLS_PATH = ROOT / "configs" / "shared" / "tool-registry.yaml"


def _registry_ids() -> set[str]:
    registry = capabilities._load_registry(str(TOOLS_PATH), [])
    return {tool.id for tool in registry.list(include_hidden=True)}


def test_every_canary_tool_is_registered() -> None:
    missing = sorted(CANARY_TOOL_IDS - _registry_ids())
    assert missing == [], (
        "the runner can dispatch these ids but no registry entry declares them, so they can never "
        "reach a catalog: " + ", ".join(missing)
    )


def test_the_host_role_can_reach_every_canary_tool() -> None:
    catalog = capabilities.build_agent_tool_catalog(
        agent_role="host_pentest",
        current_phase="l4_control_validation",
        tools_path=str(TOOLS_PATH),
    )
    reachable = {
        str(tool.tool_id)
        for tool in (
            tuple(getattr(catalog, "callable_tools", ()) or ())
            + tuple(getattr(catalog, "gated_tools", ()) or ())
        )
        if getattr(tool, "tool_id", "")
    }
    missing = sorted(CANARY_TOOL_IDS - reachable)
    assert missing == [], (
        "the host role's catalog cannot reach these canary tools, so the L4/L5 advice that names "
        "them is advice the model cannot take: " + ", ".join(missing)
    )

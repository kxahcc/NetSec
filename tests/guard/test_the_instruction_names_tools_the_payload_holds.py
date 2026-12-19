"""An instruction that names a tool the payload does not hold is advice the model cannot take.

Measured 2026-09-20 on the payload a *run agent* actually receives: the claim-invariant system
prompt says "use skill_search/skill_suggest/skill_chain before skill_load", and the envelope's
skill policy says the same -- while ``skill_suggest``, ``skill_chain``, ``skill_unload`` and
``run_history_search`` were absent from the resident payload for all three roles.  The same
two runs (r25/r26) called no skill tool at all.  The resident workhorse list was built for
exactly this failure ("An advice that names a tool the model does not hold is advice it cannot
take"), but it only covered the scanning tools, so the Skill family's own advice still named
tools the model did not hold.

Two rules, both read from the product's own strings instead of a second hand-written list:

* the **claim-invariant** instruction text (the system prompt template and the envelope's skill
  policy) may only name tools every runner role holds in its resident payload;
* the **role-scoped** prompt brief may only name tools that role's catalog can reach (held,
  gated or simply not installed -- but never silently absent).

The detector is proven non-vacuous: dropping an id from the resident starting kit makes it
report exactly that id.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from netsec_control_plane import tool_capabilities as capabilities  # noqa: E402
from agent.integrations.mcp import BOOTSTRAP_TOOL_IDS  # noqa: E402
from netsec_legacy_v2_runtime.agent_worker_runner import native_tool_runtime_model_tools  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import _direct_model_tools  # noqa: E402
from netsec_legacy_v2_runtime import host_target_worker  # noqa: E402

TOOLS_PATH = ROOT / "configs" / "shared" / "tool-registry.yaml"
RUNNER_ROLES = ("host_pentest", "web_asset_intelligence", "supervisor")

#: The instruction text the model reads that is *the same for every claim* -- the system
#: prompt template and the context policy strings.  A tool named here has to be held by
#: every role, because every role receives it.
INVARIANT_INSTRUCTION_SOURCES = (
    (
        "services/control_plane/netsec_agent_framework/context_chain.py",
        "_render_prompts",
    ),
    (
        "services/control_plane/netsec_agent_framework/agent_execution.py",
        "_runtime_context_refs",
    ),
)

#: The role-scoped brief: the tools it names depend on the role and phase it is built for, so
#: the rule is reachability for that role rather than residence.
ROLE_BRIEF_SOURCE = (
    "services/control_plane/netsec_control_plane/agent_prompt_projection.py",
    "_build_agent_prompt_brief",
)
HOST_TARGET_POLICY_SOURCE = (
    "tests/fixtures/netsec_legacy_v2_runtime/host_target_context.py",
    "_SYSTEM_POLICY",
)

_WORD = re.compile(r"\b[a-z][a-z0-9_]{2,40}\b")


def _registered_tool_ids() -> frozenset[str]:
    registry = capabilities._load_registry(str(TOOLS_PATH), [])
    return frozenset(
        {tool.id for tool in registry.list(include_hidden=True)}
        | set(BOOTSTRAP_TOOL_IDS)
    )


def _instruction_strings(source: tuple[str, str]) -> tuple[str, ...]:
    """Every string literal inside one function -- the text that function can emit."""

    path, function = source
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == function
        ):
            return tuple(
                child.value
                for child in ast.walk(node)
                if isinstance(child, ast.Constant) and isinstance(child.value, str)
            )
    raise AssertionError(f"{path}::{function} moved; update this guard with it")


def _named_tool_ids(source: tuple[str, str]) -> tuple[str, ...]:
    known = _registered_tool_ids()
    named = {
        token
        for text in _instruction_strings(source)
        for token in _WORD.findall(text)
        if token in known
    }
    return tuple(sorted(named))


def _constant_named_tool_ids(source: tuple[str, str]) -> tuple[str, ...]:
    path, constant = source
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    values: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(
            isinstance(target, ast.Name) and target.id == constant
            for target in node.targets
        ):
            continue
        values = [
            child.value
            for child in ast.walk(node.value)
            if isinstance(child, ast.Constant) and isinstance(child.value, str)
        ]
        break
    assert values, f"{path}::{constant} moved; update this guard with it"
    known = _registered_tool_ids()
    return tuple(
        sorted(
            {
                token
                for text in values
                for token in _WORD.findall(text)
                if token in known
            }
        )
    )


def _resident_payload_ids(
    role: str, *, starting_kit_ids: tuple[str, ...] | None = None
) -> set[str]:
    """The tool names a run agent of this role is handed, built the way the runner does."""

    catalog = capabilities.build_agent_tool_catalog(
        agent_role=role,  # type: ignore[arg-type]
        current_phase="web_surface_assessment",
        tools_path=str(TOOLS_PATH),
        mcp_servers_path="",
        max_tools=capabilities.RESIDENT_TOOL_CAP,
        resident_core=True,
    ).model_dump(mode="json")
    envelope = {
        "tool_catalog": catalog,
        "resident_tool_core": True,
        "node_phase": "web_surface_assessment",
        "agent_role": role,
    }
    registry = capabilities._load_registry(str(TOOLS_PATH), [])
    tools = native_tool_runtime_model_tools(include_knowledge=True)
    tools.extend(
        _direct_model_tools(
            envelope=envelope,
            registry=registry,
            cap=capabilities.RESIDENT_TOOL_CAP,
        )
    )
    return {
        str(((item.get("function") or {}).get("name") or ""))
        for item in tools
        if isinstance(item, dict)
    }


def _role_catalog_ids(role: str) -> set[str]:
    catalog = capabilities.build_agent_tool_catalog(
        agent_role=role,  # type: ignore[arg-type]
        current_phase="",
        tools_path=str(TOOLS_PATH),
        mcp_servers_path="",
        max_tools=300,
        include_hidden=True,
    ).model_dump(mode="json")
    return {
        str(item.get("tool_id"))
        for key in (
            "bootstrap_tools",
            "callable_tools",
            "gated_tools",
            "unavailable_tools",
        )
        for item in (catalog.get(key) or ())
    }


def test_the_claim_invariant_instruction_only_names_tools_every_role_holds() -> None:
    for source in INVARIANT_INSTRUCTION_SOURCES:
        named = _named_tool_ids(source)
        assert named, (
            f"{source} names no tool at all -- the guard is looking at the wrong text"
        )
        for role in RUNNER_ROLES:
            held = _resident_payload_ids(role)
            missing = sorted(set(named) - held)
            assert missing == [], (
                f"{source[0]}::{source[1]} tells every role to use {missing}, "
                f"and the {role} run-agent payload does not hold them"
            )


def test_the_role_brief_only_names_tools_the_role_can_reach() -> None:
    named = _named_tool_ids(ROLE_BRIEF_SOURCE)
    assert named, (
        f"{ROLE_BRIEF_SOURCE} names no tool at all -- the guard is looking at the wrong text"
    )
    for role in RUNNER_ROLES:
        missing = sorted(set(named) - _role_catalog_ids(role))
        assert missing == [], (
            f"the prompt brief names {missing}, which the {role} catalog drops"
        )


def test_host_target_policy_only_names_tools_its_payload_holds() -> None:
    named = _constant_named_tool_ids(HOST_TARGET_POLICY_SOURCE)
    assert named, (
        "the Host target policy names no registered tool -- guard source is wrong"
    )
    held = _resident_payload_ids("host_pentest") & set(
        host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS
    )
    missing = sorted(set(named) - held)
    assert missing == [], (
        "the persistent Host target policy names tools its direct payload does not hold: "
        + ", ".join(missing)
    )


def test_the_check_notices_a_tool_the_payload_drops(monkeypatch) -> None:
    """Non-vacuity: stop holding the named family and the rule reports exactly those ids.

    This plants the regression the guard exists for (the starting kit that stopped carrying the
    Skill family), not a synthetic one: the catalogue cache keys do not include the core list,
    so the plant clears it.
    """

    named = _named_tool_ids(INVARIANT_INSTRUCTION_SOURCES[0])
    held = _resident_payload_ids("host_pentest")
    assert {"skill_search", "skill_load", "skill_suggest", "skill_chain"} <= held, held

    capabilities._CATALOG_CACHE.clear()
    monkeypatch.setattr(capabilities, "_NAMED_HARNESS_TOOL_IDS", ())
    try:
        capabilities._CATALOG_CACHE.clear()
        shrunk = _resident_payload_ids("host_pentest")
    finally:
        capabilities._CATALOG_CACHE.clear()
    reported = sorted(set(named) - shrunk)
    assert reported == ["skill_chain", "skill_suggest"], (
        f"the plant should report exactly the dropped skill tools, reported {reported}"
    )

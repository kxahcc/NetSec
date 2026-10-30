from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE_ROOT = REPO_ROOT / "services" / "api" / "netsec_control_plane"
_APPEND_EVENT_NAMES = {"append_event", "_append_event"}
_KNOWN_DYNAMIC_HELPER_NAMES = {
    "_external_mcp_tool_call_event_type",
    "_mcp_resource_read_event_type",
    "_mcp_resources_list_event_type",
    "lifecycle_event_type",
}
_KNOWN_DYNAMIC_PREFIX_FORMATS = {
    "f'{event_type_prefix}_created'",
    "f'{event_type_prefix}_stage_candidate'",
}


def _module_string_constants() -> dict[str, str]:
    constants: dict[str, str] = {}
    for path in CONTROL_PLANE_ROOT.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            if not isinstance(node, ast.Assign):
                continue
            if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name):
                    constants[target.id] = node.value.value
    return constants


def _event_type_expressions() -> list[tuple[Path, int, ast.expr]]:
    expressions: list[tuple[Path, int, ast.expr]] = []
    for path in CONTROL_PLANE_ROOT.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not (isinstance(node.func, ast.Attribute) and node.func.attr in _APPEND_EVENT_NAMES):
                continue
            for keyword in node.keywords:
                if keyword.arg == "event_type":
                    expressions.append((path, keyword.value.lineno, keyword.value))
    return expressions


def _assert_event_type_expression_is_governed(
    expression: ast.expr,
    constants: dict[str, str],
) -> None:
    from netsec_control_plane.event_taxonomy import classify_event_type

    if isinstance(expression, ast.Constant):
        assert isinstance(expression.value, str)
        assert classify_event_type(expression.value) is not None, expression.value
        return
    if isinstance(expression, ast.Name):
        value = constants.get(expression.id)
        if value is not None:
            assert classify_event_type(value) is not None, value
        return
    if isinstance(expression, ast.Attribute):
        assert expression.attr == "event_type", ast.unparse(expression)
        return
    if isinstance(expression, ast.IfExp):
        _assert_event_type_expression_is_governed(expression.body, constants)
        _assert_event_type_expression_is_governed(expression.orelse, constants)
        return
    if isinstance(expression, ast.JoinedStr):
        first = expression.values[0] if expression.values else None
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            assert classify_event_type(first.value) is not None, first.value
            return
        assert ast.unparse(expression) in _KNOWN_DYNAMIC_PREFIX_FORMATS, ast.unparse(expression)
        return
    if isinstance(expression, ast.Call):
        if (
            isinstance(expression.func, ast.Name)
            and expression.func.id == "str"
            and len(expression.args) == 1
            and isinstance(expression.args[0], (ast.Attribute, ast.Subscript))
        ):
            forwarded = expression.args[0]
            if isinstance(forwarded, ast.Attribute):
                assert forwarded.attr == "event_type", ast.unparse(forwarded)
            else:
                assert (
                    isinstance(forwarded.value, ast.Name)
                    and "event" in forwarded.value.id.lower()
                    and isinstance(forwarded.slice, ast.Constant)
                    and forwarded.slice.value == "event_type"
                ), ast.unparse(forwarded)
            return
        assert ast.unparse(expression.func) in _KNOWN_DYNAMIC_HELPER_NAMES, ast.unparse(expression.func)
        return
    raise AssertionError(f"ungoverned dynamic event_type expression: {ast.unparse(expression)}")


def test_control_plane_event_type_sources_are_governed() -> None:
    constants = _module_string_constants()
    expressions = _event_type_expressions()

    assert expressions, "expected append_event call sites to scan"
    for path, line, expression in expressions:
        try:
            _assert_event_type_expression_is_governed(expression, constants)
        except AssertionError as exc:
            raise AssertionError(f"{path}:{line}: {exc}") from exc


def test_dynamic_event_type_values_have_a_taxonomy_category() -> None:
    from netsec_control_plane.app_helpers import (
        _external_mcp_tool_call_event_type,
        _mcp_resource_read_event_type,
        _mcp_resources_list_event_type,
    )
    from netsec_control_plane.event_taxonomy import classify_event_type
    from netsec_control_plane.report_lifecycle import lifecycle_event_type

    event_types = {
        "agent_runtime.task_created",
        "agent_runtime.task_stage_candidate",
        "agent_runtime.skill_draft_created",
        "agent_runtime.skill_draft_stage_candidate",
        "graph_run.created",
    }
    event_types.update(
        lifecycle_event_type(status)
        for status in ("draft", "in_review", "final", "superseded", "deleted", "unknown")
    )
    event_types.update(
        _external_mcp_tool_call_event_type(SimpleNamespace(status=status))
        for status in ("dry_run", "blocked", "failed", "completed")
    )
    event_types.update(
        _mcp_resources_list_event_type(SimpleNamespace(status=status))
        for status in ("dry_run", "blocked", "failed", "completed")
    )
    event_types.update(
        _mcp_resource_read_event_type(SimpleNamespace(status=status))
        for status in ("dry_run", "blocked", "failed", "completed")
    )

    unclassified = sorted(
        event_type for event_type in event_types if classify_event_type(event_type) is None
    )
    assert unclassified == [], "unclassified dynamic event types: " + ", ".join(unclassified)


def test_event_taxonomy_categories_are_stable() -> None:
    from netsec_control_plane.event_taxonomy import classify_event_type

    assert classify_event_type("agent_runtime.task_updated") == "execution"
    assert classify_event_type("asm_depth.state_advanced") == "execution"
    assert classify_event_type("graph_run.created") == "execution"
    assert classify_event_type("engagement.created") == "product"
    assert classify_event_type("knowledge.network_context_fetch_completed") == "knowledge"
    assert classify_event_type("action_request.created") == "governance"
    assert classify_event_type("external_mcp.tool_call_completed") == "integration"
    assert classify_event_type("regression.case_completed") == "evaluation"
    assert classify_event_type("totally_unknown_event") is None


def test_in_memory_store_rejects_unclassified_event_types() -> None:
    from netsec_v2_contracts import ContractViolation
    from netsec_control_plane import EngagementCreateRequest
    from netsec_control_plane.store import InMemoryControlPlaneStore

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-taxonomy", root_domains=("example.test",))
    )
    store.append_event(
        "eng-taxonomy",
        event_type="graph_run.created",
        actor="test",
        payload={},
    )

    with pytest.raises(ContractViolation, match="unclassified durable event_type"):
        store.append_event(
            "eng-taxonomy",
            event_type="totally_unknown_event",
            actor="test",
            payload={},
        )


def test_execution_entry_modules_use_the_explicit_event_emitter() -> None:
    for path in (
        CONTROL_PLANE_ROOT / "agent_framework_bridge.py",
        CONTROL_PLANE_ROOT / "route_platform.py",
        CONTROL_PLANE_ROOT / "route_engagements_runtime.py",
        CONTROL_PLANE_ROOT / "route_engagements_agent_graph.py",
        CONTROL_PLANE_ROOT / "route_engagements_misc.py",
        CONTROL_PLANE_ROOT / "app.py",
        CONTROL_PLANE_ROOT / "app_helpers.py",
        CONTROL_PLANE_ROOT / "attack_chains.py",
    ):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        direct_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append_event"
        ]
        emitter_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "emit_control_plane_event"
        ]

        assert direct_calls == [], f"{path} must not call append_event directly"
        assert emitter_calls, f"{path} must emit durable events explicitly"

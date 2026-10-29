from __future__ import annotations

import ast
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE_ROOT = REPO_ROOT / "services" / "api" / "netsec_control_plane"


def test_control_plane_literal_event_types_have_a_taxonomy_category() -> None:
    from netsec_control_plane.event_taxonomy import classify_event_type

    event_types: set[str] = set()
    for path in CONTROL_PLANE_ROOT.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not (isinstance(node.func, ast.Attribute) and node.func.attr == "append_event"):
                continue
            for keyword in node.keywords:
                if (
                    keyword.arg == "event_type"
                    and isinstance(keyword.value, ast.Constant)
                    and isinstance(keyword.value.value, str)
                ):
                    event_types.add(keyword.value.value)

    unclassified = sorted(
        event_type
        for event_type in event_types
        if classify_event_type(event_type) is None
    )

    assert unclassified == [], (
        "every literal append_event event_type must declare a taxonomy category: "
        + ", ".join(unclassified)
    )


def test_event_taxonomy_categories_are_stable() -> None:
    from netsec_control_plane.event_taxonomy import classify_event_type

    assert classify_event_type("agent_runtime.task_updated") == "execution"
    assert classify_event_type("engagement.created") == "product"
    assert classify_event_type("knowledge.network_context_fetch_completed") == "knowledge"
    assert classify_event_type("action_request.created") == "governance"
    assert classify_event_type("external_mcp.tool_call_completed") == "integration"
    assert classify_event_type("regression.case_completed") == "evaluation"
    assert classify_event_type("totally_unknown_event") is None

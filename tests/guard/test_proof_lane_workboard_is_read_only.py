from __future__ import annotations

import ast
import copy
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE_ROOT = REPO_ROOT / "services" / "api" / "netsec_control_plane"
WORKBOARD_PATH = CONTROL_PLANE_ROOT / "proof_lane_workboard.py"

_FORBIDDEN_CALL_NAMES = frozenset(
    {
        "append_event",
        "_append_event",
        "claim",
        "lease",
        "release",
        "heartbeat",
        "run",
        "invoke",
        "stream",
        "checkpoint",
    }
)
_FORBIDDEN_IMPORT_FRAGMENTS = (
    "event_emitter",
    "agent_runtime",
    "store",
    "execution_core",
    "agent_worker_daemon",
)


def _tree() -> ast.Module:
    return ast.parse(WORKBOARD_PATH.read_text(encoding="utf-8"), filename=str(WORKBOARD_PATH))


def test_workboard_module_has_no_mutating_or_execution_calls() -> None:
    tree = _tree()
    offenders: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = ""
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            name = node.func.attr
        if name in _FORBIDDEN_CALL_NAMES:
            offenders.append(f"{WORKBOARD_PATH}:{node.lineno}:{name}")
    assert offenders == [], "workboard must stay read-only: " + ", ".join(offenders)


def test_workboard_module_imports_no_runtime_authority() -> None:
    tree = _tree()
    imported = "\n".join(
        str(node.module or "")
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    )
    imported += "\n" + "\n".join(
        alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names
    )
    offenders = [fragment for fragment in _FORBIDDEN_IMPORT_FRAGMENTS if fragment in imported]
    assert offenders == [], f"workboard imported runtime authority: {offenders}"


def test_only_app_state_context_consumes_workboard_in_production() -> None:
    consumers: list[str] = []
    for path in (REPO_ROOT / "services").rglob("*.py"):
        if "__pycache__" in path.parts or path == WORKBOARD_PATH:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            module = str(node.module or "") if isinstance(node, ast.ImportFrom) else ""
            if module.endswith("proof_lane_workboard"):
                consumers.append(path.relative_to(REPO_ROOT).as_posix())
                break
    assert consumers == ["services/api/netsec_control_plane/app.py"]


def test_build_is_pure_and_repeatable() -> None:
    from netsec_control_plane.proof_lane_workboard import build_lane_workboard

    channels = [
        {"channel_id": "obligation:info", "category": "info_disclosure"},
        {"channel_id": "obligation:cmdi", "category": "command_injection"},
    ]
    events = [
        {
            "event_type": "agent_runtime.tool_loop_turn_recorded",
            "run_id": "run-1",
            "payload": {
                "metadata": {
                    "final_content_json": {
                        "l3_candidates": [
                            {
                                "id": "candidate:info",
                                "work_order_ref": "obligation:info",
                                "proof_lane_id": "web.info_exposure",
                            }
                        ]
                    }
                }
            },
        }
    ]
    channels_before = copy.deepcopy(channels)
    events_before = copy.deepcopy(events)

    first = build_lane_workboard(channels, events, run_id="run-1")
    second = build_lane_workboard(channels, events, run_id="run-1")

    assert first == second
    assert channels == channels_before
    assert events == events_before

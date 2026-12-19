from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agent.core.run_state import RunState
from agent.storage.session import SessionStore


def export_run_skill(
    *,
    run_dir: str | Path,
    run_id: str,
    output_dir: str | Path,
    name: str | None = None,
    include_raw: bool = False,
) -> Path:
    run_dir = Path(run_dir)
    output_root = Path(output_dir)
    state_path = run_dir / "run-state.json"
    if not state_path.exists():
        raise FileNotFoundError(f"Missing run-state.json for run {run_id}")
    state = RunState.from_dict(json.loads(state_path.read_text(encoding="utf-8")))
    session = SessionStore.open_existing(run_dir, run_id)
    replay = session.build_replay_summary(limit=30) if session.has_session_data() else {}
    skill_name = _safe_name(name or _default_skill_name(state))
    skill_dir = output_root / skill_name
    skill_dir.mkdir(parents=True, exist_ok=True)

    manifest = _skill_manifest(state, replay, run_dir=run_dir, include_raw=include_raw, skill_name=skill_name)
    (skill_dir / "skill.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (skill_dir / "SKILL.md").write_text(_skill_markdown(state, replay, manifest), encoding="utf-8")
    (skill_dir / "run-summary.json").write_text(json.dumps(_run_summary(state, replay), ensure_ascii=False, indent=2), encoding="utf-8")
    recap = session.load_recap() if session.has_session_data() else None
    if recap:
        (skill_dir / "recap.json").write_text(json.dumps(recap, ensure_ascii=False, indent=2), encoding="utf-8")
    if include_raw:
        (skill_dir / "source-run.txt").write_text(str(run_dir), encoding="utf-8")
    return skill_dir


def _skill_manifest(
    state: RunState,
    replay: dict[str, Any],
    *,
    run_dir: Path,
    include_raw: bool,
    skill_name: str,
) -> dict[str, Any]:
    tools = _tool_sequence(replay)
    return {
        "name": skill_name,
        "source_run_id": state.run_id,
        "source_run_dir": str(run_dir) if include_raw else "",
        "target_input_type": state.intent.target_input_type,
        "mode": state.intent.mode,
        "planner": state.intent.planner,
        "phase": state.phase,
        "selected_target_present": bool(state.selected_target),
        "success_levels": state.summary.__dict__,
        "tool_sequence": tools,
        "requires": {
            "authorized_scope": True,
            "target_reconfirmation": True,
            "human_gate_for_high_risk": True,
            "same_tool_registry": "configs/shared/tool-registry.yaml",
        },
        "safety": [
            "Use only inside the authorized local lab.",
            "Do not reuse source target identifiers blindly; re-confirm the target for each run.",
            "High-risk, RCE, crash, and exploit execution follows the selected safe_mode/manual_review/open_mode policy.",
        ],
    }


def _skill_markdown(state: RunState, replay: dict[str, Any], manifest: dict[str, Any]) -> str:
    open_services = [service for service in state.services if service.state == "open"]
    tool_sequence = manifest.get("tool_sequence", [])
    lines = [
        f"# {_title(manifest['name'])}",
        "",
        "## Purpose",
        "",
        "Reuse the successful reasoning pattern from a prior authorized NetSec Agent run without copying raw exploit steps.",
        "",
        "## Preconditions",
        "",
        "- Confirm the target is inside the current authorized scope.",
        "- Run `python -m agent doctor` before using this skill.",
        "- Keep the selected risk mode and human gates active.",
        "",
        "## Source Pattern",
        "",
        f"- Source run: `{state.run_id}`",
        f"- Mode: `{state.intent.mode}`",
        f"- Planner: `{state.intent.planner}`",
        f"- Final phase: `{state.phase}`",
        f"- Success levels: L1={state.summary.l1_discovery}, L2={state.summary.l2_hypothesis}, L3={state.summary.l3_validation}, L4={state.summary.l4_control}, L5={state.summary.l5_impact}",
        "",
        "## Observed Service Shape",
        "",
    ]
    if not open_services:
        lines.append("- No open services recorded in the source run.")
    for service in open_services[:12]:
        product = " ".join(part for part in (service.product, service.version) if part).strip()
        lines.append(f"- `{service.port}/{service.protocol}` {service.service} {product}".rstrip())
    lines.extend(["", "## Tool Sequence", ""])
    if not tool_sequence:
        lines.append("- No model tool sequence was recorded.")
    for index, item in enumerate(tool_sequence[:20], start=1):
        tool_id = item.get("tool_id") or "unknown"
        phase = item.get("phase") or "unknown"
        status = item.get("status") or item.get("planned", "")
        lines.append(f"{index}. `{tool_id}` during `{phase}` {status}".rstrip())
    lines.extend(
        [
            "",
            "## Reuse Guidance",
            "",
            "- Start with `python -m agent run --target <authorized-target> --live` or bounded discovery.",
            "- Let the model choose tools; use this skill as memory guidance, not as a fixed script.",
            "- If the service shape diverges, prefer new enumeration over replaying old actions.",
            "- Stop at policy gates unless the mode, snapshot state, and human confirmation all allow continuation.",
        ]
    )
    return "\n".join(lines) + "\n"


def _run_summary(state: RunState, replay: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": state.run_id,
        "mode": state.intent.mode,
        "planner": state.intent.planner,
        "phase": state.phase,
        "success_levels": state.summary.__dict__,
        "services": [service.__dict__ for service in state.services if service.state == "open"],
        "hypotheses": [hypothesis.__dict__ for hypothesis in state.hypotheses],
        "tool_usage": replay.get("tool_usage", {}),
        "phase_sequence": replay.get("flow", {}).get("phase_sequence", []),
    }


def _tool_sequence(replay: dict[str, Any]) -> list[dict[str, Any]]:
    sequence: list[dict[str, Any]] = []
    for turn in replay.get("recent_turns", []) if isinstance(replay.get("recent_turns"), list) else []:
        if not isinstance(turn, dict):
            continue
        phase = str(turn.get("phase") or "")
        for call in turn.get("tool_calls", []) if isinstance(turn.get("tool_calls"), list) else []:
            if isinstance(call, dict):
                sequence.append({"phase": phase, "tool_id": call.get("tool_id"), "planned": "planned"})
        attachments = turn.get("attachments") if isinstance(turn.get("attachments"), dict) else {}
        for feedback in attachments.get("tool_feedback", []) if isinstance(attachments.get("tool_feedback"), list) else []:
            if isinstance(feedback, dict):
                sequence.append(
                    {
                        "phase": str(feedback.get("phase") or phase),
                        "tool_id": feedback.get("tool_id"),
                        "status": feedback.get("status"),
                    }
                )
    return sequence


def _default_skill_name(state: RunState) -> str:
    service_hint = "netsec"
    open_services = [service for service in state.services if service.state == "open"]
    if open_services:
        service_hint = open_services[0].service or f"port-{open_services[0].port}"
    return f"netsec-{service_hint}-{state.intent.mode}"


def _safe_name(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "-", value.strip().lower()).strip("-")
    return cleaned or "netsec-skill"


def _title(value: str) -> str:
    return " ".join(part.capitalize() for part in value.replace("_", "-").split("-") if part)

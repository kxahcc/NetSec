"""Event-derived progress for each channel inside its proof lane.

This module is a read model.  It never claims work, opens a task or advances a
graph.  It answers one bounded question for the Host scheduler: for each
channel, which lane stages are required, which stages already have recorded
objects, and what is the next stage.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .proof_lanes import proof_contract_for_channel


L3_STAGE = "l3_safe_validation"
POC_STAGE = "poc_strategy_selection"
COMMAND_STAGE = "command_primitive_verification"
L4_STAGE = "l4_control_validation"
L5_STAGE = "l5_impact_validation"

_STAGE_OBJECT_KEYS: dict[str, tuple[str, ...]] = {
    L3_STAGE: ("l3_candidates",),
    POC_STAGE: ("poc_strategies", "strategies"),
    COMMAND_STAGE: ("command_primitives",),
    L4_STAGE: ("control_validations",),
    L5_STAGE: ("impact_validations",),
}

_STAGE_REF_KEYS: dict[str, tuple[str, ...]] = {
    L3_STAGE: ("work_order_ref", "channel_ref", "channel_id", "id"),
    POC_STAGE: ("channel_refs", "channel_ref", "channel_id", "id"),
    COMMAND_STAGE: ("channel_ref", "channel_finding_id", "channel_id", "id"),
    L4_STAGE: ("channel_ref", "channel_finding_id", "control_channel", "id"),
    L5_STAGE: ("channel_ref", "channel_finding_id", "channel_id", "id"),
}


def _strings(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return tuple(str(item).strip() for item in value if str(item).strip())
    return (str(value).strip(),) if str(value).strip() else ()


def _event_payload(event: Any) -> Mapping[str, Any]:
    payload = event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    return payload if isinstance(payload, Mapping) else {}


def _event_type(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "")
    return str(getattr(event, "event_type", "") or "")


def _event_run_id(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("run_id") or "")
    return str(getattr(event, "run_id", "") or "")


def _body(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    nested = payload.get("payload")
    return nested if isinstance(nested, Mapping) else payload


def _token(value: Any) -> str:
    text = str(value or "").strip().lower()
    for prefix in ("candidate:", "finding:", "work_order:", "channel:"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    return re.sub(r"-[0-9a-f]{6,}$", "", text)


def _channel_aliases(channel: Mapping[str, Any]) -> set[str]:
    aliases: set[str] = set()
    for key in ("channel_id", "finding_id", "id"):
        value = str(channel.get(key) or "").strip()
        if value:
            aliases.add(value)
            aliases.add(_token(value))
    return aliases


def _refs_match(refs: Iterable[str], aliases: set[str]) -> bool:
    for ref in refs:
        value = str(ref or "").strip()
        if not value:
            continue
        if value in aliases or _token(value) in aliases:
            return True
    return False


def _stage_rows(events: Sequence[Any], *, run_id: str) -> list[tuple[str, dict[str, Any]]]:
    allowed_run_ids = {None, "", run_id}
    rows: list[tuple[str, dict[str, Any]]] = []
    for event in events:
        if _event_type(event) != "agent_runtime.tool_loop_turn_recorded":
            continue
        if _event_run_id(event) not in allowed_run_ids:
            continue
        payload = _event_payload(event)
        body = _body(payload)
        metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
        sources: list[Mapping[str, Any]] = [body, payload, metadata]
        final_content = metadata.get("final_content_json")
        if isinstance(final_content, Mapping):
            sources.append(final_content)
        final_content = body.get("final_content_json")
        if isinstance(final_content, Mapping):
            sources.append(final_content)
        for stage, object_keys in _STAGE_OBJECT_KEYS.items():
            seen: set[str] = set()
            for source in sources:
                for key in object_keys:
                    for raw in source.get(key) or ():
                        if not isinstance(raw, Mapping):
                            continue
                        row = dict(raw)
                        identity = str(row.get("id") or row.get("ref") or "").strip()
                        if not identity:
                            identity = repr(sorted(row.items()))
                        dedupe = f"{stage}:{identity}"
                        if dedupe in seen:
                            continue
                        seen.add(dedupe)
                        rows.append((stage, row))
        seen_declared: set[str] = set()
        for source in sources:
            for key in ("declared_claim_objects", "declared_poc_strategies"):
                for raw in source.get(key) or ():
                    if not isinstance(raw, Mapping):
                        continue
                    row = dict(raw)
                    stage = _declared_claim_stage(row)
                    if not stage:
                        continue
                    identity = str(row.get("id") or row.get("ref") or "").strip()
                    if not identity:
                        identity = repr(sorted(row.items()))
                    dedupe = f"{stage}:{identity}"
                    if dedupe in seen_declared:
                        continue
                    seen_declared.add(dedupe)
                    rows.append((stage, row))
    return rows


def _stage_refs(stage: str, row: Mapping[str, Any]) -> tuple[str, ...]:
    refs: list[str] = []
    for key in _STAGE_REF_KEYS[stage]:
        refs.extend(_strings(row.get(key)))
    return tuple(dict.fromkeys(refs))


def _declared_claim_stage(row: Mapping[str, Any]) -> str:
    identity = str(row.get("id") or row.get("ref") or "").strip().lower()
    for prefix, stage in (
        ("candidate:", L3_STAGE),
        ("poc_strategy:", POC_STAGE),
        ("command_primitive:", COMMAND_STAGE),
        ("l4_control:", L4_STAGE),
        ("l5_impact:", L5_STAGE),
    ):
        if identity.startswith(prefix):
            return stage
    level = str(row.get("level") or row.get("evidence_level") or "").strip().lower()
    return {
        "l3_candidate": L3_STAGE,
        "candidate": L3_STAGE,
        "poc_strategy": POC_STAGE,
        "command_primitive": COMMAND_STAGE,
        "l4_control": L4_STAGE,
        "l5_impact": L5_STAGE,
    }.get(level, "")


@dataclass(frozen=True)
class LaneWorkItem:
    channel_id: str
    finding_id: str
    category: str
    lane_id: str
    required_stages: tuple[str, ...]
    completed_stages: tuple[str, ...]
    current_stage: str
    terminal: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "finding_id": self.finding_id,
            "category": self.category,
            "lane_id": self.lane_id,
            "required_stages": list(self.required_stages),
            "completed_stages": list(self.completed_stages),
            "current_stage": self.current_stage,
            "terminal": self.terminal,
        }


def build_lane_workboard(
    channels: Iterable[Mapping[str, Any]],
    events: Sequence[Any],
    *,
    run_id: str = "",
) -> dict[str, Any]:
    stage_rows = _stage_rows(events, run_id=run_id)
    items: list[LaneWorkItem] = []
    unattributed_refs: list[dict[str, Any]] = []
    for channel in channels:
        if not isinstance(channel, Mapping):
            continue
        aliases = _channel_aliases(channel)
        if not aliases:
            continue
        category = str(channel.get("category") or "").strip()
        lane = proof_contract_for_channel(channel)
        required = [L3_STAGE]
        if lane.requires_poc_strategy:
            required.append(POC_STAGE)
        if lane.requires_command_primitive:
            required.append(COMMAND_STAGE)
        if lane.requires_l4:
            required.append(L4_STAGE)
        if lane.requires_l5:
            required.append(L5_STAGE)
        completed: list[str] = []
        for stage in required:
            if any(
                row_stage == stage and _refs_match(_stage_refs(stage, row), aliases)
                for row_stage, row in stage_rows
            ):
                completed.append(stage)
        current = next((stage for stage in required if stage not in completed), "")
        items.append(
            LaneWorkItem(
                channel_id=str(channel.get("channel_id") or "").strip(),
                finding_id=str(channel.get("finding_id") or "").strip(),
                category=category,
                lane_id=lane.lane_id,
                required_stages=tuple(required),
                completed_stages=tuple(completed),
                current_stage=current,
                terminal=not current,
            )
        )
    attributed_tokens = {
        alias
        for channel in channels
        if isinstance(channel, Mapping)
        for alias in _channel_aliases(channel)
    }
    for stage, row in stage_rows:
        refs = _stage_refs(stage, row)
        if refs and not any(str(ref) in attributed_tokens or _token(ref) in attributed_tokens for ref in refs):
            unattributed_refs.append(
                {
                    "stage": stage,
                    "ref": str(row.get("id") or row.get("ref") or ""),
                    "channel_refs": list(refs),
                }
            )
    by_lane: dict[str, dict[str, int]] = {}
    by_stage: dict[str, int] = {}
    for item in items:
        lane_counts = by_lane.setdefault(item.lane_id, {"terminal": 0, "open": 0})
        lane_counts["terminal" if item.terminal else "open"] += 1
        stage = item.current_stage or "terminal"
        by_stage[stage] = by_stage.get(stage, 0) + 1
    return {
        "schema_version": "netsec.proof_lane_workboard/1",
        "items": [item.as_dict() for item in items],
        "counts_by_lane": by_lane,
        "counts_by_stage": by_stage,
        "unattributed_refs": unattributed_refs[:24],
    }

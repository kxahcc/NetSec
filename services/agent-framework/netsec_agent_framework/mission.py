from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlparse


MISSION_SCOPE_ROOT_LIMIT = 32
MISSION_SCOPE_TEXT_LIMIT = 1200
WORK_ORDER_LIMIT = 64
WORK_ORDER_TEXT_LIMIT = 800
WORK_ORDER_REF_LIMIT = 16


def _bounded_text(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def _bounded_strings(value: Any, *, limit: int, item_limit: int) -> list[str]:
    return list(
        dict.fromkeys(
            _bounded_text(item, item_limit)
            for item in value or ()
            if _bounded_text(item, item_limit)
        )
    )[:limit]


def normalize_mission_scope(value: Any) -> dict[str, Any]:
    """Normalize the pinned mission scope without turning it into a prompt dump."""

    if not isinstance(value, Mapping):
        return {}
    scope_snapshot_id = _bounded_text(value.get("scope_snapshot_id"), 200)
    if not scope_snapshot_id:
        return {}
    return {
        "schema_version": "netsec.kernel_mission_scope/1",
        "scope_snapshot_id": scope_snapshot_id,
        "mission_id": _bounded_text(value.get("mission_id"), 200),
        "allowed_roots": _bounded_strings(
            value.get("allowed_roots"),
            limit=MISSION_SCOPE_ROOT_LIMIT,
            item_limit=500,
        ),
        "denied_patterns": _bounded_strings(
            value.get("denied_patterns"),
            limit=64,
            item_limit=300,
        ),
        "risk_mode": _bounded_text(value.get("risk_mode") or "manual_review", 80),
        "proof_channels": _bounded_strings(
            value.get("proof_channels"),
            limit=16,
            item_limit=500,
        ),
        "objectives": _bounded_text(value.get("objectives"), MISSION_SCOPE_TEXT_LIMIT),
    }


def normalize_work_order(value: Any) -> dict[str, Any] | None:
    """Normalize one bounded, cross-node validation work order."""

    if not isinstance(value, Mapping):
        return None
    work_order_id = _bounded_text(value.get("work_order_id"), 200)
    if not work_order_id:
        return None
    return {
        "work_order_id": work_order_id,
        "target": _bounded_text(value.get("target"), 1000),
        "tool_id": _bounded_text(value.get("tool_id"), 200),
        "hypothesis": _bounded_text(value.get("hypothesis"), WORK_ORDER_TEXT_LIMIT),
        "evidence_level": _bounded_text(
            value.get("evidence_level") or "l3_safe_validation",
            120,
        ),
        "required_evidence": _bounded_strings(
            value.get("required_evidence"),
            limit=12,
            item_limit=200,
        ),
        "evidence_refs": _bounded_strings(
            value.get("evidence_refs"),
            limit=WORK_ORDER_REF_LIMIT,
            item_limit=300,
        ),
        "status": _bounded_text(value.get("status") or "ready", 80),
        "updated_at": _bounded_text(value.get("updated_at"), 80),
    }


def merge_work_orders(*groups: Iterable[Any]) -> list[dict[str, Any]]:
    """Merge work orders by id; a later row replaces an earlier lifecycle state."""

    merged: dict[str, dict[str, Any]] = {}
    for group in groups:
        for value in group or ():
            normalized = normalize_work_order(value)
            if normalized is None:
                continue
            work_order_id = normalized["work_order_id"]
            merged.pop(work_order_id, None)
            merged[work_order_id] = normalized
    return list(merged.values())[:WORK_ORDER_LIMIT]


def _host(value: str) -> str:
    text = str(value or "").strip().lower()
    parsed = urlparse(text)
    if parsed.scheme:
        return (parsed.hostname or "").lower()
    return text.split("/", 1)[0].split(":", 1)[0]


def target_allowed_by_mission_scope(
    target: str,
    scope: Mapping[str, Any] | None,
) -> tuple[bool, str]:
    """Whether a concrete target is inside the pinned mission scope.

    An absent scope keeps the isolated kernel smoke backward-compatible.  A
    supplied scope is authoritative: the target must match an allowed root and
    must not match a denied pattern.
    """

    normalized_scope = normalize_mission_scope(scope)
    if not normalized_scope:
        return True, "mission_scope_absent"
    target_text = str(target or "").strip()
    for pattern in normalized_scope["denied_patterns"]:
        if pattern and pattern.lower() in target_text.lower():
            return False, f"denied_pattern:{pattern}"
    allowed_roots = normalized_scope["allowed_roots"]
    if not allowed_roots:
        return False, "mission_scope_has_no_allowed_roots"
    target_host = _host(target_text)
    for root in allowed_roots:
        if root == "*":
            return True, "allowed_root:wildcard"
        root_text = root.rstrip("/")
        if target_text == root_text or target_text.startswith(root_text + "/"):
            return True, f"allowed_root:{root}"
        root_host = _host(root_text)
        if target_host and root_host and target_host == root_host:
            if "/" not in root_text.split("://", 1)[-1]:
                return True, f"allowed_root:{root}"
    return False, "target_outside_allowed_roots"


def mission_scope_summary(scope: Mapping[str, Any] | None) -> dict[str, Any]:
    normalized = normalize_mission_scope(scope)
    if not normalized:
        return {}
    return {
        "scope_snapshot_id": normalized["scope_snapshot_id"],
        "mission_id": normalized["mission_id"],
        "allowed_roots": normalized["allowed_roots"][:8],
        "denied_patterns": normalized["denied_patterns"][:8],
        "risk_mode": normalized["risk_mode"],
        "proof_channels": normalized["proof_channels"][:8],
    }


def work_order_summaries(work_orders: Iterable[Mapping[str, Any] | None]) -> list[dict[str, Any]]:
    normalized = merge_work_orders(work_orders)
    return [
        {
            "work_order_id": item["work_order_id"],
            "status": item["status"],
            "evidence_level": item["evidence_level"],
            "tool_id": item["tool_id"],
            "target": item["target"],
            "required_evidence": item["required_evidence"][:6],
            "evidence_refs": item["evidence_refs"][:6],
        }
        for item in normalized[:12]
    ]

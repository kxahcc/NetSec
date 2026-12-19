from __future__ import annotations

import hashlib


def stable_product_id(kind: str, *parts: object, length: int = 24) -> str:
    """Build a deterministic, URL-safe product identity from immutable lineage."""

    normalized = ":".join(str(part).strip() for part in parts if str(part).strip())
    digest = hashlib.sha256(f"{kind}:{normalized}".encode("utf-8")).hexdigest()[:length]
    return f"{kind}_{digest}"


def stage1_mission_id(engagement_id: str) -> str:
    return stable_product_id("mission", engagement_id, "web_asset", "primary")


def host_mission_id(engagement_id: str, host_run_id: str) -> str:
    return stable_product_id("mission", engagement_id, "host_pentest", host_run_id)


def mission_id_for(engagement_id: str, *, host_run_id: str | None = None) -> str:
    return host_mission_id(engagement_id, host_run_id) if host_run_id else stage1_mission_id(engagement_id)


def graph_run_id_for(conversation_id: str, branch_id: str = "") -> str:
    return stable_product_id("graph_run", conversation_id, branch_id or "primary")


def graph_thread_id_for(conversation_id: str) -> str:
    return stable_product_id("thread", conversation_id)


def runtime_conversation_id(
    engagement_id: str,
    agent_role: str,
    host_run_id: str | None = None,
) -> str:
    """Canonical user conversation id shared by Runtime, Mission and Graph APIs."""

    parts = ("session", engagement_id, agent_role, host_run_id or "main")
    raw = ".".join(_safe_runtime_part(str(part)) for part in parts)
    if len(raw) <= 150:
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"{raw[:137]}.{digest}"


def _safe_runtime_part(value: str) -> str:
    cleaned = "".join(
        character if character.isalnum() or character in {"-", "_", "."} else "_"
        for character in value.strip()
    )
    return cleaned[:80] or "x"

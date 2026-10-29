from __future__ import annotations

from typing import Literal


EventCategory = Literal[
    "product",
    "execution",
    "knowledge",
    "governance",
    "integration",
    "evaluation",
]


_EVENT_CATEGORY_PREFIXES: tuple[tuple[str, EventCategory], ...] = (
    ("agent_action.", "governance"),
    ("agent_context.", "knowledge"),
    ("agent_framework.", "execution"),
    ("agent_graph.", "execution"),
    ("agent_runtime.", "execution"),
    ("action_governance.", "governance"),
    ("action_request.", "governance"),
    ("api_contract.", "execution"),
    ("asset_graph.", "integration"),
    ("asset_review.", "product"),
    ("assets.", "product"),
    ("attack_chain.", "execution"),
    ("browser_session.", "execution"),
    ("canary.", "execution"),
    ("channel_journal.", "execution"),
    ("conversation.", "product"),
    ("conversation_memory.", "knowledge"),
    ("cve_intel.", "knowledge"),
    ("engagement.", "product"),
    ("evidence_diff.", "evaluation"),
    ("external_mcp.", "integration"),
    ("handoffs.", "product"),
    ("host_run.", "product"),
    ("host_runs.", "product"),
    ("hook.", "integration"),
    ("knowledge.", "knowledge"),
    ("learning_loop.", "knowledge"),
    ("mission.", "product"),
    ("notification.", "integration"),
    ("operator.", "product"),
    ("operator_intake.", "product"),
    ("passive_discovery.", "execution"),
    ("playbook.", "execution"),
    ("poc_contract.", "execution"),
    ("proxy_send_raw.", "execution"),
    ("proxy_session.", "execution"),
    ("quotas.", "product"),
    ("regression.", "evaluation"),
    ("report.", "product"),
    ("retention.", "product"),
    ("roe.", "product"),
    ("schedule.", "product"),
    ("scope.", "product"),
    ("secret_scan.", "execution"),
    ("skill.", "knowledge"),
    ("spa_snapshot.", "execution"),
    ("stage1.", "execution"),
    ("stage_gate.", "governance"),
    ("subagent_consistency.", "evaluation"),
    ("targets.", "product"),
    ("test_identity.", "product"),
    ("web_surface.", "execution"),
    ("web_traffic.", "execution"),
    ("zap.", "execution"),
)


def classify_event_type(event_type: str) -> EventCategory | None:
    """Classify a durable event by its stable namespace."""

    text = str(event_type or "").strip()
    for prefix, category in _EVENT_CATEGORY_PREFIXES:
        if text.startswith(prefix):
            return category
    return None

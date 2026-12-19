from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import (
    _build_agent_knowledge_query,
    _work_order_classes_from_events,
)
from netsec_legacy_v2_runtime.runner_helpers import _knowledge_gateway_request
from netsec_control_plane.app_models import AgentContextRequest
from netsec_v2_contracts import AgentEvent  # noqa: E402


def _event(event_type: str, payload: dict[str, object]) -> AgentEvent:
    return AgentEvent(
        event_id=f"event-{event_type}-{len(payload)}",
        engagement_id="eng",
        event_type=event_type,
        actor="agent_worker",
        payload=payload,
        created_at=datetime.now(timezone.utc),
    )


def test_work_order_classes_are_read_from_host_events() -> None:
    events = (
        _event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "agent_work_orders": [
                        {"id": "WO-1", "category": "sqli"},
                        {"id": "WO-2", "category": "file_upload"},
                        {"id": "WO-3", "category": "not_a_vulnerability_class"},
                    ]
                }
            },
        ),
        _event(
            "agent_runtime.host_stage_tool_loop_progress",
            {"attack_work_order_refs": ["obligation:web:endpoint:http://target.test/a::::csrf"]},
        ),
    )

    assert _work_order_classes_from_events(events) == ("sqli", "file_upload", "csrf")


def test_knowledge_query_carries_scope_and_work_order_context() -> None:
    host_run = SimpleNamespace(
        handoff=SimpleNamespace(
            target=SimpleNamespace(service=""),
            scope_snapshot=SimpleNamespace(
                objectives="Validate SQL injection, command injection, XSS, file inclusion, and CSRF."
            ),
            skill_refs=[],
            service_findings=[],
        )
    )
    flow_state = SimpleNamespace(current_phase="l3_safe_validation", recommended_actions=())
    query = _build_agent_knowledge_query(
        AgentContextRequest(agent_role="host_pentest", explicit_goal="Continue the Host proof loop"),
        agent_role="host_pentest",
        target_assets=(),
        assessment=None,
        host_run=host_run,
        flow_state=flow_state,
        work_order_classes=("sqli", "file_upload", "csrf"),
    )

    assert "Validate SQL injection, command injection" in query.query
    assert "sqli validation methodology" in query.query
    assert "file_upload validation methodology" in query.query
    assert set(query.vulnerability_families) >= {"sqli", "file_upload", "csrf"}
    assert {"web", "upstream"}.isdisjoint(
        {source_type.value for source_type in query.source_types}
    )
    assert {
        "builtin",
        "imported_file",
        "tool_doc",
    } <= {source_type.value for source_type in query.source_types}


def test_knowledge_search_can_explicitly_select_source_types() -> None:
    _method, _path, payload, _suffix = _knowledge_gateway_request(
        "knowledge_search",
        {
            "query": "CVE enrichment",
            "source_types": ["web", "upstream", "", "builtin"],
            "include_untrusted": True,
        },
        allowed_hosts=["target.test"],
    )

    assert payload["source_types"] == ["web", "upstream", "builtin"]

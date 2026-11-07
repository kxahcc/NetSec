"""Agent framework execution packet tests (tool intents)."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.slow

import sys  # noqa: E402
from pathlib import Path  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_agent_framework.agent_execution import (  # noqa: E402
    _compact_attack_channels,
    _native_intent,
    _target_from_context,
    _tool_intents,
)


def test_validation_node_requires_specialized_tools() -> None:
    context_plan = {
        "tool_preflight": {
            "native_callable_tool_ids": (
                "curl_http_probe",
                "sqlmap_safe_probe",
                "ffuf_content_discovery",
                "nuclei_safe_templates",
                "zap_active_scan",
                "browser_verify",
                "payload_generate",
                "secret_scan_run",
                "kali_bash_exec",
            ),
            "gated_tool_ids": (),
        }
    }
    intents = _tool_intents(
        node_id="web_access_validation",
        context_plan_summary=context_plan,
        framework_summary={},
        tool_catalog={"callable_tools": []},
        resource_refs=[],
    )
    by_id = {item.tool_id: item for item in intents}
    for tool_id in (
        "curl_http_probe",
        "sqlmap_safe_probe",
        "ffuf_content_discovery",
        "nuclei_safe_templates",
        "zap_active_scan",
        "browser_verify",
        "payload_generate",
        "secret_scan_run",
    ):
        assert tool_id in by_id, f"{tool_id} missing from intents"
        assert by_id[tool_id].required is True, f"{tool_id} should be required at validation nodes"


def test_l3_tool_intents_preserve_live_catalog_order_without_class_ranking() -> None:
    context_plan = {
        "tool_preflight": {
            "native_callable_tool_ids": (
                "nmap_scan",
                "msfrpcd_status_check",
                "curl_http_probe",
                "sqlmap_safe_probe",
                "browser_verify",
                "kali_bash_exec",
            ),
            "gated_tool_ids": (),
        }
    }
    intents = _tool_intents(
        node_id="l3_safe_validation",
        context_plan_summary=context_plan,
        framework_summary={},
        tool_catalog={"callable_tools": []},
        resource_refs=[],
        obligations=(
            ("obligation:web:endpoint:http://target.test/sqli::::sqli", "sqli"),
            ("obligation:web:endpoint:http://target.test/upload::::file_upload", "file_upload"),
        ),
    )
    native_order = [item.tool_id for item in intents if item.source == "native_tool_runtime"]

    assert native_order == [
        "nmap_scan",
        "msfrpcd_status_check",
        "curl_http_probe",
        "sqlmap_safe_probe",
        "browser_verify",
        "kali_bash_exec",
    ]


def test_runtime_target_prefers_the_service_endpoint_over_a_bare_ip_asset() -> None:
    context = {
        "target_assets": [
            {"asset_id": "asset-ip", "asset_type": "ip", "ip": "127.0.0.1"},
            {"asset_id": "asset-service", "asset_type": "service", "value": "127.0.0.1:9100"},
        ]
    }

    target = _target_from_context(
        context,
        target_asset_ids=["asset-ip", "asset-service"],
    )

    assert target == "127.0.0.1:9100"


def test_l3_intent_batches_probes_and_keeps_unprobed_work_orders_unresolved() -> None:
    intent = _native_intent("l3_safe_validation")

    assert "Batch independent probes" in intent
    assert "unresolved channel_verdict" in intent
    assert "never an l3_candidate" in intent


def test_attack_channel_context_is_bounded_and_compact() -> None:
    channels = tuple(
        {
            "channel_id": f"channel-{index}",
            "finding_id": f"finding-{index}",
            "category": "sqli",
            "url": f"https://target.test/path?query={index}",
            "param": "query",
            "method": "GET",
            "evidence_refs": [f"ev-{index}-a", f"ev-{index}-b", f"ev-{index}-c"],
            "verbose_stage1_metadata": "x" * 2000,
        }
        for index in range(60)
    )
    channels = (
        {
            **channels[0],
            "severity_signal": "info",
            "source": "observed_surface",
        },
        {
            **channels[1],
            "severity_signal": "high",
            "source": "stage1_handoff",
        },
        *channels[2:],
    )

    compact = _compact_attack_channels(channels)

    assert len(compact) == 48
    assert compact[0]["channel_id"] == "channel-1"
    assert compact[0]["evidence_refs"] == ["ev-1-a", "ev-1-b"]
    assert "verbose_stage1_metadata" not in compact[0]


def test_validation_node_does_not_require_tools_outside_validation_set() -> None:
    context_plan = {"tool_preflight": {"native_callable_tool_ids": ("nmap_scan",), "gated_tool_ids": ()}}
    intents = _tool_intents(
        node_id="web_access_validation",
        context_plan_summary=context_plan,
        framework_summary={},
        tool_catalog={"callable_tools": []},
        resource_refs=[],
    )
    by_id = {item.tool_id: item for item in intents}
    assert by_id["nmap_scan"].required is False


def test_sanitize_tool_message_pairs_demotes_orphan_tool_messages():
    from netsec_control_plane.agent_worker_runner import _sanitize_tool_message_pairs

    messages = [
        {"role": "system", "content": "s"},
        {"role": "user", "content": "u"},
        {"role": "assistant", "content": "a", "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "x", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
        {"role": "tool", "tool_call_id": "call_orphan", "content": "lost"},
    ]
    cleaned = _sanitize_tool_message_pairs(messages)
    roles = [m["role"] for m in cleaned]
    assert roles == ["system", "user", "assistant", "tool", "user"]
    assert "unpaired" in cleaned[-1]["content"]


def test_sanitize_tool_message_pairs_strips_redundant_top_level_fields():
    from netsec_control_plane.agent_worker_runner import _sanitize_tool_message_pairs

    messages = [
        {"role": "user", "content": "u"},
        {"role": "assistant", "content": "a", "tool_calls": [
            {"id": "call_9", "type": "function", "name": "", "arguments": "", "function": {"name": "x", "arguments": "{}"}}
        ]},
    ]
    cleaned = _sanitize_tool_message_pairs(messages)
    call = cleaned[-1]["tool_calls"][0]
    assert "name" not in call
    assert "arguments" not in call
    assert call["function"]["name"] == "x"


def test_sanitize_tool_message_pairs_repairs_truncated_arguments_json():
    import json

    from netsec_agent_framework.sdk_message_window import message_token_count
    from netsec_control_plane.agent_worker_runner import _sanitize_tool_message_pairs

    messages = [
        {
            "role": "assistant",
            "content": "calling a tool",
            "tool_calls": [
                {
                    "id": "call_truncated",
                    "type": "function",
                    "function": {
                        "name": "stage1_prioritisation",
                        "arguments": '{"items":[{"reason":"unterminated',
                    },
                }
            ],
        },
        {"role": "tool", "tool_call_id": "call_truncated", "content": "ok"},
    ]

    cleaned = _sanitize_tool_message_pairs(messages)
    encoded = cleaned[0]["tool_calls"][0]["function"]["arguments"]
    parsed = json.loads(encoded)

    assert parsed["_invalid_arguments"] is True
    assert "unterminated" in parsed["_arguments_preview"]
    assert message_token_count(cleaned) > 0


def test_langchain_compaction_keeps_tool_messages_paired():
    from netsec_agent_framework.sdk_message_window import trim_message_window

    messages = [
        {"role": "system", "content": "s"},
        {"role": "user", "content": "u"},
        {"role": "assistant", "content": "t0", "tool_calls": [{"id": "c0", "function": {"name": "x", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c0", "content": "r0"},
        {"role": "assistant", "content": "t1", "tool_calls": [{"id": "c1", "function": {"name": "y", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "r1"},
    ]
    trimmed = trim_message_window(messages[2:], max_tokens=20)

    active_calls: set[str] = set()
    for row in trimmed:
        if row.get("role") == "assistant":
            active_calls = {
                str(call.get("id") or "")
                for call in (row.get("tool_calls") or ())
            }
        elif row.get("role") == "tool":
            assert str(row.get("tool_call_id") or "") in active_calls


def _ber(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 128:
        return bytes([tag, length]) + content
    head = length.to_bytes(4, "big").lstrip(b"\x00") or b"\x00"
    return bytes([tag, 0x80 | len(head)]) + head + content


def _ldap_bind_bindrequest(dn: str) -> bytes:
    message_id = _ber(0x02, b"\x01")
    version = _ber(0x02, b"\x03")
    name = _ber(0x04, dn.encode("utf-8"))
    auth = bytes([0x80, 0x00])
    bind_op = _ber(0x60, version + name + auth)
    return _ber(0x30, message_id + bind_op)


def test_ldap_octet_strings_extracts_dn_with_token():
    from netsec_control_plane.interactions import _ldap_octet_strings

    token = "deadbeefdeadbeefdeadbeefdeadbeef"
    raw = _ldap_bind_bindrequest(f"cn={token},dc=lab")
    strings = _ldap_octet_strings(raw)
    assert any(token in item for item in strings)


def test_interaction_store_matches_token_in_text():
    from netsec_control_plane.interactions import InteractionStore

    store = InteractionStore()
    token, _url, _expires = store.start(purpose="ldap test", ttl_seconds=300)
    assert store.match_token_in_text(f"ldap://x/{token}/cn=anything") == token
    assert store.match_token_in_text("no token here") == ""


def _catalog_with_agent_lifecycle_tools():
    return {
        "callable_tools": [
            {"tool_id": "agent_finish", "callable": True, "visible_to_llm": True, "availability": "available", "input_schema": {"type": "object", "properties": {}}, "source": "builtin", "phases": (), "risk_level": "low", "notes": "finish"},
            {"tool_id": "agent_stop", "callable": True, "visible_to_llm": True, "availability": "available", "input_schema": {"type": "object", "properties": {}}, "source": "builtin", "phases": (), "risk_level": "low", "notes": "stop"},
        ],
        "gated_tools": [],
        "external_mcp_tools": [],
    }


def test_root_agent_direct_tools_exclude_finish_but_keep_child_stop():
    from netsec_control_plane.agent_worker_runner import _direct_tool_names

    root_names = _direct_tool_names(
        envelope={"agent_role": "host_pentest", "node_phase": "validation", "is_subagent": False, "tool_catalog": _catalog_with_agent_lifecycle_tools()},
        cap=64,
    )
    assert "agent_finish" not in root_names
    # The root owns the child lifecycle and needs agent_stop to terminate a
    # non-contributing subagent. Only child completion (agent_finish) is
    # subagent-only.
    assert "agent_stop" in root_names


def test_subagent_direct_tools_keep_finish_and_stop():
    from netsec_control_plane.agent_worker_runner import _direct_tool_names

    sub_names = _direct_tool_names(
        envelope={"agent_role": "subagent", "node_phase": "validation", "is_subagent": True, "tool_catalog": _catalog_with_agent_lifecycle_tools()},
        cap=64,
    )
    assert "agent_finish" in sub_names
    assert "agent_stop" in sub_names

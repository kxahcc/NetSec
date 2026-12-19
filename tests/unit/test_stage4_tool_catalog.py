"""Stage-4 deterministic check: every Host node keeps its required tools.

The direct tool catalog is capped (64 for host_pentest) but role-required
tools must bypass the cap.  This test re-checks every Host phase with a
deliberately inflated catalog so a future catalog growth can never silently
drop a node's core toolkit.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from agent.core.tool_call import provider_tool_function_name  # noqa: E402
from agent.integrations.mcp import BOOTSTRAP_TOOL_IDS, NATIVE_KNOWLEDGE_TOOL_IDS  # noqa: E402
from netsec_legacy_v2_runtime.agent_worker_runner import _direct_model_tools  # noqa: E402
from netsec_legacy_v2_runtime.agent_worker_runner import _normalize_model_deferred_status  # noqa: E402
from netsec_legacy_v2_runtime.agent_worker_runner import _run_agent_node_model_hint  # noqa: E402
from netsec_control_plane.context_planner import _required_tool_ids  # noqa: E402

HOST_PHASES = (
    "host_context_bootstrap",
    "l1_service_recheck",
    "web_attack_channel_review",
    "web_existence_validation",
    "web_access_validation",
    "l2_hypothesis_generation",
    "l3_safe_validation",
    "poc_strategy_selection",
    "command_primitive_verification",
    "l4_control_validation",
    "l5_impact_validation",
    "host_evidence_judge",
    "host_repair_reflection",
    "host_checkpoint_resume",
    "host_report_recovery",
)

# Placeholder ids that are not registered anywhere; they exist only to inflate
# the catalog well past the cap and prove required tools are not truncated.
EXTRA_TOOLS = tuple(f"distractor_tool_{index:03d}" for index in range(80))

_HARDCODED = frozenset(
    {
        "tool_search",
        "tool_detail",
        "resource_read",
        "prompt_get",
        "online_search",
        "tool_call",
        "skill_search",
        "skill_load",
        "skill_unload",
        "skill_suggest",
        "skill_chain",
        "knowledge_search",
        "knowledge_get_chunk",
        "knowledge_get_section",
        "knowledge_graph_expand",
        "knowledge_verify_citation",
        "knowledge_get_document_metadata",
        "cve_lookup",
    }
)


def _build_envelope(phase: str, tool_ids: tuple[str, ...]) -> dict:
    catalog = [
        {
            "tool_id": tool_id,
            "title": tool_id,
            "callable": True,
            "visible_to_llm": True,
            "phases": (phase,),
            "source": "native_adapter",
            "input_schema": {},
        }
        for tool_id in tool_ids
    ]
    return {
        "agent_role": "host_pentest",
        "node_phase": phase,
        "tool_catalog": {"callable_tools": catalog},
    }


def _required_direct_ids(phase: str) -> tuple[str, ...]:
    return tuple(
        tool_id
        for tool_id in _required_tool_ids("host_pentest", phase)
        if tool_id not in BOOTSTRAP_TOOL_IDS
        and tool_id not in NATIVE_KNOWLEDGE_TOOL_IDS
        and tool_id not in _HARDCODED
    )


def test_every_host_phase_keeps_required_tools_under_inflated_catalog() -> None:
    for phase in HOST_PHASES:
        required = _required_direct_ids(phase)
        assert required, phase
        envelope = _build_envelope(phase, (*required, *EXTRA_TOOLS))
        tools = _direct_model_tools(envelope=envelope, registry=None, cap=64)
        names = {
            str((tool.get("function") or {}).get("name") or tool.get("tool_id") or "")
            for tool in tools
        }
        missing = [
            tool_id
            for tool_id in required
            if provider_tool_function_name(tool_id) not in names
        ]
        assert not missing, f"{phase}: required tools missing from direct catalog: {missing}"
        # The cap may be exceeded by required rows (bypass) but never by the
        # +32 safety margin.
        assert len(tools) <= 64 + 32, f"{phase}: catalog grew past the hard ceiling: {len(tools)}"



def test_auxiliary_workers_get_bounded_direct_catalog() -> None:
    # Knowledge/skill loaders and evidence judges do not need the Host
    # workhorse schemas; their direct catalog stays small while required
    # tools (not present here) would still bypass the cap.
    for worker_kind, expected_cap in (
        ("knowledge_retriever", 10),
        ("skill_loader", 10),
        ("evidence_judge", 14),
    ):
        catalog = [
            {
                "tool_id": tool_id,
                "title": tool_id,
                "callable": True,
                "visible_to_llm": True,
                "phases": ("host_context_bootstrap",),
                "source": "native_adapter",
                "input_schema": {},
            }
            for tool_id in EXTRA_TOOLS
        ]
        envelope = {
            "agent_role": "host_pentest",
            "worker_kind": worker_kind,
            "node_phase": "host_context_bootstrap",
            "tool_catalog": {"callable_tools": catalog},
        }
        tools = _direct_model_tools(envelope=envelope, registry=None, cap=64)
        assert len(tools) <= expected_cap, (worker_kind, len(tools))
def test_run_agent_node_model_hint_fast_vs_strong() -> None:
    # 评审/收尾节点走快模型路线；深测/执行节点走强模型路线。
    assert _run_agent_node_model_hint("host_evidence_judge") == "fast"
    assert _run_agent_node_model_hint("host_report_recovery") == "fast"
    assert _run_agent_node_model_hint("web_attack_channel_review") == "fast"
    assert _run_agent_node_model_hint("l1_service_recheck") == "strong"
    assert _run_agent_node_model_hint("l3_safe_validation") == "strong"
    assert _run_agent_node_model_hint("command_primitive_verification") == "strong"
    assert _run_agent_node_model_hint("unknown_node") == ""
    assert _run_agent_node_model_hint("") == ""


def test_defer_without_repair_actions_becomes_failed() -> None:
    envelope = {"response_language": "en-US"}
    normalized = {
        "status": "deferred",
        "summary": "needs gated approval",
        "next_action": "pending",
        "repair_actions": [],
        "evidence_ref_ids": [],
        "failure_attribution": {},
        "metadata": {},
    }
    out = _normalize_model_deferred_status(normalized, envelope=envelope)
    assert out["status"] == "failed"
    assert out["blocker"] == "defer_without_repair_actions"
    assert out["failure_attribution"]["category"] == "gave_up_without_plan"
    assert out["failure_attribution"]["blockers"] == ("defer_without_repair_actions",)


def test_defer_requesting_operator_becomes_blocked() -> None:
    envelope = {"response_language": "en-US"}
    base = {
        "status": "deferred",
        "summary": "need approval",
        "next_action": "wait for operator",
        "repair_actions": ["request operator approval to run sqlmap on login param"],
        "evidence_ref_ids": ["ev_tool_abc"],
        "failure_attribution": {"category": "evidence_insufficient", "blockers": ("l5_impact_pending",)},
        "metadata": {},
    }
    out = _normalize_model_deferred_status(base, envelope=envelope)
    assert out["status"] == "blocked"
    assert out["blocker"] == "waiting_operator_input"
    assert out["failure_attribution"]["category"] == "operator_gate"
    assert "Waiting for operator input" in out["next_action"]


def test_defer_with_repair_actions_becomes_completed_unresolved() -> None:
    envelope = {"response_language": "en-US"}
    normalized = {
        "status": "deferred",
        "summary": "channel refuted",
        "next_action": "close",
        "repair_actions": ["run sqlmap_safe_probe on remaining login params"],
        "evidence_ref_ids": [],
        "failure_attribution": {},
        "metadata": {},
    }
    out = _normalize_model_deferred_status(
        normalized,
        envelope=envelope,
    )
    assert out["status"] == "completed"
    assert out["blocker"] == ""
    assert out["failure_attribution"]["category"] == "unresolved_with_repair"
    assert out["failure_attribution"]["blockers"] == ()
    assert "unresolved" in out["summary"]


def test_poc_defer_closes_as_terminal_unresolved_with_a_repair_plan() -> None:
    normalized = {
        "status": "deferred",
        "summary": "strategy was not emitted",
        "next_action": "let the judge inspect the evidence",
        "repair_actions": ["emit_poc_strategy_refs"],
        "evidence_ref_ids": [],
        "failure_attribution": {"category": "strategy_selection", "blockers": ()},
        "metadata": {},
    }

    out = _normalize_model_deferred_status(
        normalized,
        envelope={"node_id": "poc_strategy_selection", "risk_mode": "open_mode"},
    )

    assert out["status"] == "completed"
    assert out["blocker"] == "poc_strategy_unresolved_terminal"
    assert out["failure_attribution"]["blockers"] == (
        "poc_strategy_unresolved_terminal",
    )


def test_defer_with_structured_output_invalid_stays_deferred_for_contract_retry() -> None:
    """Contract-invalid deferrals must NOT be mapped to terminal states.

    If _normalize_model_deferred_status rewrote them, _contract_retry_plan
    would no longer see structured_output_invalid and the node would close as
    unresolved-with-repair, silently skipping downstream deep-test nodes.
    """
    envelope = {"response_language": "en-US"}
    normalized = {
        "status": "deferred",
        "summary": "missing channel verdicts",
        "next_action": "retry with complete verdicts",
        "repair_actions": ["emit channel_verdicts for every channel"],
        "evidence_ref_ids": [],
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ("channel_verdicts_missing",),
        },
        "metadata": {},
    }
    out = _normalize_model_deferred_status(normalized, envelope=envelope)
    assert out["status"] == "deferred"
    assert out["failure_attribution"]["category"] == "structured_output_invalid"


def test_run_agent_budget_blocker_enforces_run_level_token_budget() -> None:
    from netsec_legacy_v2_runtime.agent_worker_runner import _run_agent_budget_blocker

    base_meta = {"per_run_token_budget": 1_500_000}
    run_agent = {
        "metadata": {
            "target_agent_task": True,
            "run_cumulative_llm_tokens": 5_000_000,
        }
    }
    assert _run_agent_budget_blocker(run_agent, base_meta) == "run_token_budget_exhausted"

    under = {
        "metadata": {
            "target_agent_task": True,
            "run_cumulative_llm_tokens": 2_000_000,
        }
    }
    assert _run_agent_budget_blocker(under, base_meta) == ""

    # non-run-agent tasks are not gated by run-level accounting
    plain = {"metadata": {"execution_owner": "agent_worker", "run_cumulative_llm_tokens": 99_000_000}}
    assert _run_agent_budget_blocker(plain, base_meta) == ""


def test_required_tool_sets_are_known_to_planner() -> None:
    for phase in HOST_PHASES:
        required = set(_required_tool_ids("host_pentest", phase))
        assert "curl_http_probe" in required or phase in {
            "host_evidence_judge",
            "host_repair_reflection",
            "host_checkpoint_resume",
            "host_report_recovery",
            # poc_strategy_selection is a pure planning node: it selects a
            # strategy from recorded evidence and must not execute probes.
            "poc_strategy_selection",
        }


def test_host_surface_exposes_the_enumeration_tools_it_names() -> None:
    """A tool the model cannot call is a tool it does not have.

    The r11 acceptance run measured curl_http_probe 72 calls against
    httpx_probe 2, with katana / nuclei / naabu never called as tools at all,
    while the node prompt listed the professional tools.  The host_pentest
    role's function-calling surface simply did not include them, so describing
    them in prose could not help.
    """

    bootstrap_phase = set(_required_tool_ids("host_pentest", "host_context_bootstrap"))
    for tool_id in ("httpx_probe", "tlsx_probe", "cdncheck_probe", "naabu_top_ports"):
        assert tool_id in bootstrap_phase, f"{tool_id} missing from host_context_bootstrap"

    for phase in (
        "web_attack_channel_review",
        "web_existence_validation",
        "web_access_validation",
        "l2_hypothesis_generation",
        "l3_safe_validation",
    ):
        required = set(_required_tool_ids("host_pentest", phase))
        assert {"httpx_probe", "katana_crawl"} <= required, phase

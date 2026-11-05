from __future__ import annotations

import sys
import json
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from fastapi.testclient import TestClient

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.agent_graph import AgentGraphAgentCreateRequest  # noqa: E402
from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig  # noqa: E402
from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    AgentWorkerRunnerConfig,
    _apply_subagent_budget_to_config,
    _apply_subagent_token_budget,
    _build_parent_context,
    _budget_finalization_reopen_reason,
    _budget_finalization_tools,
    _engagement_uncached_remaining_from_envelope,
    _enforce_fingerprint_cve_step,
    _initial_messages,
    _normalize_final_agent_response,
    _settlement_token_reserve,
    _stable_ref,
    _subagent_budget_explicit,
    _usage_uncached_tokens,
)
from netsec_control_plane.mcp_config import LocalMCPConnectorConfigStore  # noqa: E402


def _completed(metadata: dict[str, object] | None = None) -> dict[str, object]:
    return {"status": "completed", "metadata": metadata or {}}


def test_g8_fingerprints_without_cve_lookup_retry() -> None:
    parsed = {"technologies": [{"name": "jQuery", "version": "1.11.3"}]}
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed=parsed,
        claimed_tool_ids=set(),
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "deferred"
    assert normalized["blocker"] == "cve_lookup_required"
    assert normalized["failure_attribution"]["category"] == "structured_output_invalid"
    assert "cve_lookup_required" in normalized["repair_actions"]


def test_g8_cve_lookup_in_claim_satisfies_step() -> None:
    parsed = {"technologies": [{"name": "jQuery", "version": "1.11.3"}]}
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed=parsed,
        claimed_tool_ids={"cve_lookup"},
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "completed"


def test_g8_no_fingerprints_no_retry() -> None:
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed={},
        claimed_tool_ids=set(),
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "completed"


def test_g37_retrieval_decision_policy_is_in_prompt() -> None:
    envelope = {
        "agent_role": "web_asset_intelligence",
        "node_id": "technology_waf",
        "node_phase": "web_surface_assessment",
        "system_prompt": "worker",
        "task_prompt": "",
        "response_contract": {},
    }
    messages = _initial_messages(envelope=envelope, task={"worker_kind": "technology_waf"})
    system = messages[0]["content"]
    lowered = system.lower()
    # The decision policy belongs in the prompt, but it must describe the goal
    # rather than name individual retrieval tools.
    assert "intelligence and knowledge sources" in lowered
    assert "do not retrieve" in lowered


def test_g33_skill_usage_feedback_event_recorded() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-skill-feedback-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "skill feedback task",
            "objective": "verify skill feedback",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "worker-skill",
            "worker_id": "worker-skill",
            "include_planned": True,
        },
    ).json()
    report = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "actor_id": "agent_worker",
            "lease_id": claimed["task"]["lease"]["lease_id"],
            "worker_id": "worker-skill",
            "holder_id": "worker-skill",
            "status": "completed",
            "summary": "surface mapped",
            "next_action": "none",
            "evidence_refs": ["ev:obs-1"],
            "release_lease": True,
            "metadata": {"applied_skill_refs": ["web-scan-methodology"]},
        },
    )
    assert report.status_code == 200
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    feedback = [e for e in events if e["event_type"] == "agent_runtime.skill_usage_feedback_recorded"]
    assert len(feedback) == 1
    assert feedback[0]["payload"]["skill_refs"] == ["web-scan-methodology"]
    assert feedback[0]["payload"]["evidence_ref_count"] == 1


def test_g32_distilled_skill_name_validation() -> None:
    """The ``distilled-`` prefix is a platform *naming convention*, not a content
    judgement (H4, 2026-09-16).

    This test used to require the whole distillation to be thrown away when the
    model proposed ``Bad Name``: measured on the r12 acceptance run, the
    distiller's only execution was deferred for a naming mismatch, so experience
    distillation stayed at zero for a reason that had nothing to do with the
    lesson.  The platform now normalises the proposal (``Bad Name`` ->
    ``distilled-bad-name``) and keeps the draft; ``skill_name_invalid`` remains
    for a name that cannot be normalised at all (empty after sanitising *and*
    without content to derive a stable digest from).
    """

    envelope = {
        "agent_role": "skill_distiller",
        "node_id": "skill_distiller",
        "node_phase": "skill_distiller",
        "response_language": "en-US",
        "system_prompt": "worker",
        "context_refs": {},
    }
    parsed = {
        "status": "completed",
        "summary": "draft",
        "next_action": "none",
        "evidence_judgements": [],
        "skill_draft": {"name": "Bad Name", "title": "x"},
        "distillation_basis": {},
    }
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "draft"},
        envelope=envelope,
        task={"worker_kind": "skill_distiller"},
    )
    assert normalized["status"] == "completed", "a naming convention must not lose the lesson"
    assert normalized["metadata"]["skill_draft_name_normalized"] is True
    assert normalized["metadata"]["skill_draft_candidate"]["name"] == "distilled-bad-name"

    parsed["skill_draft"]["name"] = "distilled-web-scan"
    parsed["eval_report"] = {
        "verdict": "accepted",
        "threshold_met": True,
        "evidence_refs": [],
        "repair_hint": "",
        "round": 0,
    }
    normalized_ok = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "draft"},
        envelope=envelope,
        task={"worker_kind": "skill_distiller"},
    )
    assert normalized_ok["status"] == "completed"
    assert normalized_ok["metadata"]["skill_draft_candidate"]["name"] == "distilled-web-scan"


def test_g14_runtime_entities_recorded_from_worker_report() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-entities-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "technology_waf",
            "title": "entity task",
            "objective": "verify entities",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "technology_waf",
            "holder_id": "worker-ent",
            "worker_id": "worker-ent",
            "include_planned": True,
        },
    ).json()
    report = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "actor_id": "agent_worker",
            "lease_id": claimed["task"]["lease"]["lease_id"],
            "worker_id": "worker-ent",
            "holder_id": "worker-ent",
            "status": "completed",
            "summary": "fingerprinted",
            "next_action": "none",
            "evidence_refs": ["ev:obs-1"],
            "release_lease": True,
            "metadata": {
                "service_observations": [
                    {"service": "http", "product": "nginx", "version": "1.24.0", "port": 80}
                ],
                "web_assessment_candidate": {"technologies": [{"name": "jQuery", "version": "1.11.3"}]},
            },
        },
    )
    assert report.status_code == 200
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    entity_events = [e for e in events if e["event_type"] == "agent_runtime.entity_observation_recorded"]
    assert len(entity_events) == 1
    types = {entity["entity_type"] for entity in entity_events[0]["payload"]["entities"]}
    assert types == {"service", "technology"}


def test_g40_spawn_suggests_specialist_profiles() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-spawn-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    spawned = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "sql-checker",
            "task": "validate SQL injection on the login parameter",
            "actor_id": "operator",
        },
    )
    assert spawned.status_code == 200
    suggested = spawned.json()["result"].get("suggested_profiles", [])
    assert "sql_injection_validator" in suggested


def test_long_subagent_objective_is_compacted_instead_of_500() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-spawn-long-objective"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    objective = (
        "Validate the assigned SQL injection obligation. "
        + ("Keep every claim bound to target evidence. " * 30)
        + "Stop after the exact obligation reaches a judged terminal state."
    )
    spawned = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "sql-checker",
            "task": objective,
            "actor_id": "operator",
        },
    )

    assert spawned.status_code == 200, spawned.text
    task_id = spawned.json()["result"]["task_id"]
    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    task = next(item for item in runtime["tasks"] if item["task_id"] == task_id)
    assert len(task["objective"]) <= 1200
    assert task["metadata"]["objective_compacted"] is True
    assert task["metadata"]["objective_original_chars"] == len(objective)


def test_g38_subagent_inherits_compact_context_by_default() -> None:
    assert AgentGraphAgentCreateRequest(name="x", task="y").inherit_context is False


def test_g39_failed_child_completion_suggests_retry_options() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-parent-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    parent = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={"name": "parent", "task": "coordinate validation", "actor_id": "operator"},
    ).json()
    parent_id = parent["result"]["agent_id"]
    child = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "child",
            "task": "validate channel",
            "parent_agent_id": parent_id,
            "actor_id": "operator",
        },
    ).json()
    child_id = child["result"]["agent_id"]
    finished = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents/{child_id}:finish",
        json={
            "agent_id": child_id,
            "success": False,
            "result_summary": "channel validation failed",
            "report_to_parent": True,
            "actor_id": "agent_worker",
        },
    )
    assert finished.status_code == 200
    graph = client.get(f"/engagements/{engagement_id}/agent-graph").json()
    parent_node = next(agent for agent in graph["agents"] if agent["agent_id"] == parent_id)
    assert parent_node["pending_message_count"] >= 1
    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    parent_task = next(task for task in runtime["tasks"] if task["task_id"] == parent_node["task_id"])
    inbox = " ".join(str(item) for item in parent_task["metadata"].get("agent_inbox_messages", []))
    assert "System suggestion" in inbox


def test_subagent_completion_contract_injected_into_context() -> None:
    envelope = {
        "agent_role": "web_asset_intelligence",
        "node_id": "subagent",
        "node_phase": "subagent",
        "system_prompt": "worker",
        "task_prompt": "",
        "response_contract": {},
    }
    schema = {"require_findings": True, "min_summary_chars": 20, "finding_prefix": "evidence:"}
    task = {
        "worker_kind": "subagent",
        "metadata": {"subagent_result_schema": schema},
    }
    messages = _initial_messages(envelope=envelope, task=task)
    user = {
        key: value
        for message in messages
        if message["role"] == "user"
        for key, value in json.loads(message["content"]).items()
    }
    contract = user["subagent_completion_contract"]
    assert contract["schema"] == schema
    assert "agent_finish" in contract["instruction"]
    assert "control plane validates" in contract["instruction"]

    plain = _initial_messages(envelope=envelope, task={"worker_kind": "subagent"})
    plain_user = {
        key: value
        for message in plain
        if message["role"] == "user"
        for key, value in json.loads(message["content"]).items()
    }
    assert plain_user["subagent_completion_contract"] is None


def test_subagent_completion_contract_rejects_nonconforming_finish() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-contract-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    parent = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={"name": "parent", "task": "coordinate validation", "actor_id": "operator"},
    ).json()
    parent_id = parent["result"]["agent_id"]
    child = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "sql-validator",
            "profile": "sql_injection_validator",
            "task": "validate SQLi on the login parameter",
            "parent_agent_id": parent_id,
            "actor_id": "operator",
        },
    )
    assert child.status_code == 200
    child_id = child.json()["result"]["agent_id"]
    child_task_id = child.json()["result"]["task_id"]

    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    child_task = next(task for task in runtime["tasks"] if task["task_id"] == child_task_id)
    assert child_task["metadata"].get("subagent_result_schema") == {
        "require_findings": True,
        "min_summary_chars": 20,
        "finding_prefix": "evidence:",
    }

    rejected = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents/{child_id}:finish",
        json={
            "agent_id": child_id,
            "success": True,
            "result_summary": "short",
            "findings": [],
            "report_to_parent": True,
            "actor_id": "agent_worker",
        },
    )
    assert rejected.status_code == 422
    detail = rejected.json()["detail"]
    assert detail["agent_id"] == child_id
    assert any("findings is required" in error for error in detail["contract_errors"])
    assert any("at least 20 characters" in error for error in detail["contract_errors"])

    accepted = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents/{child_id}:finish",
        json={
            "agent_id": child_id,
            "success": True,
            "result_summary": "login parameter reflects single-quote error; safe payload confirmed the injection point.",
            "findings": ["evidence:login.php?username=1%27 -- - causes SQL syntax error"],
            "report_to_parent": True,
            "actor_id": "agent_worker",
        },
    )
    assert accepted.status_code == 200
    graph = client.get(f"/engagements/{engagement_id}/agent-graph").json()
    parent_node = next(agent for agent in graph["agents"] if agent["agent_id"] == parent_id)
    assert parent_node["pending_message_count"] >= 1


def test_subagent_without_contract_skips_validation() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-nocontract-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    parent = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={"name": "parent", "task": "coordinate", "actor_id": "operator"},
    ).json()
    parent_id = parent["result"]["agent_id"]
    child = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "generic-child",
            "task": "explore",
            "parent_agent_id": parent_id,
            "actor_id": "operator",
        },
    ).json()
    child_id = child["result"]["agent_id"]
    finished = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents/{child_id}:finish",
        json={
            "agent_id": child_id,
            "success": True,
            "result_summary": "ok",
            "report_to_parent": True,
            "actor_id": "agent_worker",
        },
    )
    assert finished.status_code == 200


def test_subagent_budget_materializes_runner_caps() -> None:
    base = AgentWorkerRunnerConfig(control_plane_url="http://cp", engagement_id="eng")
    task = {
        "metadata": {
            "subagent_budget": {
                "max_turns": 4,
                "max_total_turns": 20,
                "max_tokens": 5000,
                "max_wall_clock_seconds": 120.0,
                "max_tool_wall_clock_seconds": 60.0,
                "ttl_seconds": 300,
            }
        }
    }
    effective = _apply_subagent_budget_to_config(base, task)
    assert effective.max_turns_per_task == 4
    assert effective.max_total_turns_per_task == 20
    assert effective.max_task_wall_clock_seconds == 120.0
    assert effective.max_tool_wall_clock_seconds == 60.0
    assert effective.ttl_seconds == 300
    assert _subagent_budget_explicit(task) is True

    provider = _apply_subagent_token_budget({"per_run_token_budget": 8000, "model": "x"}, task)
    assert provider["per_run_token_budget"] == 5000
    # Existing budget wins when it is smaller than the profile cap.
    tighter = _apply_subagent_token_budget({"per_run_token_budget": 2000}, task)
    assert tighter["per_run_token_budget"] == 2000

    plain = _apply_subagent_budget_to_config(base, {"metadata": {}})
    assert plain.max_turns_per_task == base.max_turns_per_task
    assert _subagent_budget_explicit({"metadata": {}}) is False


def test_settlement_token_reserve_keeps_a_bounded_final_tail() -> None:
    assert _settlement_token_reserve(0) == 0
    assert _settlement_token_reserve(1_000) == 333
    assert _settlement_token_reserve(50_000) == 5_000
    assert _settlement_token_reserve(2_000_000) == 64_000


def test_budget_finalization_reopens_only_after_the_exhausted_budget_is_raised() -> None:
    metadata = {
        "token_budget_finalization_started": True,
        "budget_finalization_per_run_token_budget": 100_000,
        "budget_finalization_engagement_uncached_remaining": 20_000,
    }

    assert _budget_finalization_reopen_reason(
        metadata,
        token_budget=100_000,
        engagement_uncached_remaining=20_000,
    ) == ""
    assert _budget_finalization_reopen_reason(
        metadata,
        token_budget=120_000,
        engagement_uncached_remaining=20_000,
    ) == "per_run_token_budget_increased"
    assert _budget_finalization_reopen_reason(
        metadata,
        token_budget=100_000,
        engagement_uncached_remaining=30_000,
    ) == "engagement_uncached_budget_increased"
    # Historical settlement records have no basis.  They remain closed rather
    # than guessing that some unrelated budget change authorizes new probes.
    assert _budget_finalization_reopen_reason(
        {"token_budget_finalization_started": True},
        token_budget=120_000,
        engagement_uncached_remaining=30_000,
    ) == ""


def test_subagent_finalization_keeps_only_agent_finish() -> None:
    tools = [
        {"type": "function", "function": {"name": "agent_finish", "parameters": {}}},
        {"type": "function", "function": {"name": "curl_http_probe", "parameters": {}}},
    ]

    assert _budget_finalization_tools(tools, explicit_subagent=True) == [tools[0]]
    assert _budget_finalization_tools(tools, explicit_subagent=False) == []


def test_uncached_usage_is_counted_the_way_the_ledger_counts_it() -> None:
    """The Worker and the gate that paused the pool must add up the same number.

    The ledger stores ``uncached_prompt_tokens + completion_tokens``
    (``store.py`` reads the miss counter, never the whole prompt).  A provider
    that reports no cache accounting therefore contributes its completion only,
    and one that reports a hit counter contributes the miss plus the completion.
    """

    assert (
        _usage_uncached_tokens(
            {
                "prompt_tokens": 1000,
                "cached_prompt_tokens": 800,
                "uncached_prompt_tokens": 200,
                "completion_tokens": 50,
            }
        )
        == 250
    )
    # The other spelling of the same number that providers use.
    assert _usage_uncached_tokens({"prompt_cache_miss_tokens": 300, "completion_tokens": 20}) == 320
    # No cache accounting: the prompt is not counted as a miss by the ledger either.
    assert _usage_uncached_tokens({"prompt_tokens": 1000, "completion_tokens": 50}) == 50


def test_a_missing_engagement_budget_is_not_read_as_zero() -> None:
    """Absence ("no cap armed") and zero ("the cap is spent") are different facts.

    Reading a missing number as zero would stop a run the operator never capped,
    which is why the envelope publishes nothing at all in that case.
    """

    assert _engagement_uncached_remaining_from_envelope({}) is None
    assert _engagement_uncached_remaining_from_envelope({"budget": {}}) is None
    assert (
        _engagement_uncached_remaining_from_envelope({"budget": {"engagement_uncached_remaining": None}})
        is None
    )
    assert (
        _engagement_uncached_remaining_from_envelope({"budget": {"engagement_uncached_remaining": -5}})
        is None
    )
    assert (
        _engagement_uncached_remaining_from_envelope(
            {"budget": {"engagement_uncached_remaining": "not a number"}}
        )
        is None
    )
    assert (
        _engagement_uncached_remaining_from_envelope({"budget": {"engagement_uncached_remaining": 0}}) == 0
    )
    assert (
        _engagement_uncached_remaining_from_envelope({"budget": {"engagement_uncached_remaining": "12000"}})
        == 12_000
    )


def test_subagent_profile_budget_surfaces_in_spawn_and_settings() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-subbudget-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    spawned = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "sql-validator",
            "profile": "sql_injection_validator",
            "task": "validate SQLi on the login parameter",
            "actor_id": "operator",
        },
    )
    assert spawned.status_code == 200
    task_id = spawned.json()["result"]["task_id"]
    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    child_task = next(task for task in runtime["tasks"] if task["task_id"] == task_id)
    budget = child_task["metadata"].get("subagent_budget", {})
    assert isinstance(budget, dict)
    assert set(budget) >= {
        "max_turns",
        "max_total_turns",
        "max_tokens",
        "max_wall_clock_seconds",
        "max_tool_wall_clock_seconds",
        "ttl_seconds",
    }
    profiles = client.get("/subagent-profiles").json()
    sql = next(item for item in profiles["profiles"] if item["profile_id"] == "sql_injection_validator")
    assert sql["budget"]["max_turns"] == 0
    assert "max_total_turns" in sql["budget"]


def test_subagent_runtime_failure_reports_to_parent() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-subfail-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    parent = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={"name": "parent", "task": "coordinate", "actor_id": "operator"},
    ).json()
    parent_id = parent["result"]["agent_id"]
    child = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "child",
            "task": "explore",
            "parent_agent_id": parent_id,
            "actor_id": "operator",
        },
    ).json()
    child_id = child["result"]["agent_id"]
    task_id = child["result"]["task_id"]

    leased = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:lease",
        json={"worker_id": "worker-sub", "holder_id": "worker-sub", "actor_id": "agent_worker"},
    )
    assert leased.status_code == 200
    lease_id = leased.json()["task"]["lease"]["lease_id"]

    turn = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-loop:turn",
        json={
            "actor_id": "agent_worker",
            "execution_id": "exec-subfail-1",
            "turn_index": 1,
            "llm_message": {"role": "assistant", "content": "failed"},
            "status": "failed",
            "summary": "subagent budget exhausted",
            "next_action": "respawn focused child",
            "failure_attribution": {
                "category": "subagent_budget_exhausted",
                "blockers": ["subagent_ttl_exceeded"],
            },
            "update_task": True,
            "release_lease": True,
            "lease_id": lease_id,
            "worker_id": "worker-sub",
            "holder_id": "worker-sub",
            "metadata": {"subagent_budget_exceeded": True},
        },
    )
    assert turn.status_code == 200, turn.text

    graph = client.get(f"/engagements/{engagement_id}/agent-graph").json()
    child_node = next(item for item in graph["agents"] if item["agent_id"] == child_id)
    assert child_node["status"] == "failed"
    parent_node = next(item for item in graph["agents"] if item["agent_id"] == parent_id)
    assert parent_node["pending_message_count"] >= 1

    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    parent_task = next(item for item in runtime["tasks"] if item["task_id"] == parent_node["task_id"])
    inbox = " ".join(str(item) for item in parent_task["metadata"].get("agent_inbox_messages", []))
    assert "Subagent terminated without completing" in inbox
    assert "subagent_budget_exhausted" in inbox

    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    completed_events = [
        event
        for event in events
        if event["event_type"] == "agent_graph.completed" and event["payload"].get("agent_id") == child_id
    ]
    assert len(completed_events) == 1
    assert completed_events[0]["payload"]["success"] is False
    assert completed_events[0]["payload"]["failure_meta"]["subagent_budget_exceeded"] is True


def test_daemon_does_not_auto_retry_budget_failures() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://cp"))

    class FakeClient:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append((path, payload))
            return {"result": {"ok": True}}

        def get_json(self, path: str) -> dict:
            return {}

    fake = FakeClient()
    budget_failed = [
        {
            "task_id": "t-budget",
            "status": "failed",
            "attempt": 1,
            "blockers": ["subagent_ttl_exceeded"],
            "metadata": {"failure_category": "subagent_budget_exhausted", "repair_actions": []},
        },
        {
            "task_id": "t-token",
            "status": "deferred",
            "attempt": 1,
            "blockers": ["llm_token_budget_exhausted"],
            "metadata": {"failure_category": "token_budget_exhausted", "repair_actions": []},
        },
    ]
    daemon._auto_retry_repairable_tasks(fake, engagement_id="eng", tasks=budget_failed)
    assert fake.posts == []

    repairable = [
        {
            "task_id": "t-repairable",
            "status": "failed",
            "attempt": 1,
            "blockers": [],
            "metadata": {"failure_category": "evidence_gap", "repair_actions": ["rebind_evidence"]},
        }
    ]
    daemon._auto_retry_repairable_tasks(fake, engagement_id="eng", tasks=repairable)
    assert any(path.endswith(":retry") for path, _ in fake.posts)


def test_subagent_evidence_namespace_scopes_refs() -> None:
    envelope = {"engagement_id": "eng", "run_id": "run"}
    task = {"task_id": "task.child", "metadata": {"evidence_namespace": "subagent:subagent_abc"}}
    ref = _stable_ref("finding", envelope, task, "l3", "login page", "1")
    assert ref.startswith("subagent:subagent_abc:finding:")
    plain = _stable_ref("finding", envelope, {"task_id": "task.root", "metadata": {}}, "l3", "login page", "1")
    assert not plain.startswith("subagent:")


def test_subagent_evidence_namespace_on_spawn_and_finish_merge() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-evns-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    parent = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={"name": "parent", "task": "coordinate", "actor_id": "operator"},
    ).json()
    parent_id = parent["result"]["agent_id"]
    parent_task_id = parent["result"]["task_id"]
    child = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "child",
            "task": "probe",
            "parent_agent_id": parent_id,
            "actor_id": "operator",
        },
    ).json()
    child_id = child["result"]["agent_id"]
    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    child_task = next(item for item in runtime["tasks"] if item["task_id"] == child["result"]["task_id"])
    namespace = child_task["metadata"]["evidence_namespace"]
    assert namespace == f"subagent:{child_id}"

    good_ref = f"{namespace}:finding:abc123"
    alias_raw = f"ev_tool_subagent:{child_id}:finding:alias456"
    alias_normalized = f"{namespace}:finding:alias456"
    accepted = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents/{child_id}:finish",
        json={
            "agent_id": child_id,
            "success": True,
            "result_summary": "child completed with scoped evidence",
            "findings": ["evidence:probe confirmed"],
            "evidence_refs": [good_ref, alias_raw],
            "accept_evidence": True,
            "report_to_parent": True,
            "actor_id": "agent_worker",
        },
    )
    assert accepted.status_code == 200
    assert accepted.json()["result"]["evidence_accepted_count"] == 2

    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    parent_task = next(item for item in runtime["tasks"] if item["task_id"] == parent_task_id)
    ledger = parent_task["metadata"].get("agent_child_evidence_refs", {})
    assert ledger.get(child_id) == [good_ref, alias_normalized]
    inbox = " ".join(str(item) for item in parent_task["metadata"].get("agent_inbox_messages", []))
    assert "Evidence refs (child namespace)" in inbox
    assert good_ref in inbox
    assert alias_normalized in inbox

    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    accepted_events = [
        event
        for event in events
        if event["event_type"] == "agent_graph.evidence_accepted"
        and event["payload"].get("child_agent_id") == child_id
    ]
    assert len(accepted_events) == 1
    assert accepted_events[0]["payload"]["parent_agent_id"] == parent_id
    assert accepted_events[0]["payload"]["evidence_refs"] == [good_ref, alias_normalized]


def test_subagent_finish_rejects_out_of_namespace_evidence() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-evns-reject-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    parent = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={"name": "parent", "task": "coordinate", "actor_id": "operator"},
    ).json()
    parent_id = parent["result"]["agent_id"]
    child = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "child",
            "task": "probe",
            "parent_agent_id": parent_id,
            "actor_id": "operator",
        },
    ).json()
    child_id = child["result"]["agent_id"]
    rejected = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents/{child_id}:finish",
        json={
            "agent_id": child_id,
            "success": True,
            "result_summary": "child completed",
            "evidence_refs": ["finding:foreign123"],
            "report_to_parent": True,
            "actor_id": "agent_worker",
        },
    )
    assert rejected.status_code == 422
    assert "must stay inside the child evidence namespace" in rejected.json()["detail"]["message"]


def test_runtime_inbox_append_merge_persists_both_messages() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-inbox-append-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    parent = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={"name": "parent", "task": "coordinate", "actor_id": "operator"},
    ).json()
    task_id = parent["result"]["task_id"]
    for index, text in enumerate(("first message", "second message"), start=1):
        updated = client.post(
            f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:update",
            json={
                "actor_id": "agent_worker",
                "status": None,
                "summary": "",
                "metadata": {
                    "agent_pending_messages": index,
                    "agent_inbox_append": [text],
                    "agent_inbox_message_ids_append": [f"msg-{index}"],
                },
            },
        )
        assert updated.status_code == 200
    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    task = next(item for item in runtime["tasks"] if item["task_id"] == task_id)
    inbox = [str(item) for item in task["metadata"].get("agent_inbox_messages", [])]
    assert inbox == ["first message", "second message"]
    assert [str(item) for item in task["metadata"].get("agent_inbox_message_ids", [])] == ["msg-1", "msg-2"]


def test_parent_context_is_structured_and_injected_into_child() -> None:
    envelope = {
        "agent_role": "web_asset_intelligence",
        "node_id": "subagent",
        "node_phase": "subagent",
        "system_prompt": "worker",
        "task_prompt": "",
        "response_contract": {},
        "objective": "validate the login channel",
        "scope_snapshot_id": "scope-123",
        "risk_mode": "safe_mode",
        "autonomy_mode": "bounded_exploration",
        "conversation_memory": [
            {"kind": "conclusion", "summary": "login wall detected at /login"},
            {"kind": "conclusion", "summary": "credentials not found in public sources"},
            {"kind": "conclusion", "summary": "third memory row"},
        ],
        "project_memory": [{"content": "project fact"}],
    }
    task = {"task_id": "task.parent", "objective": "validate the login channel", "metadata": {}}
    context = _build_parent_context(envelope, task, inherit_context=False)
    assert context["task_book"] == "validate the login channel"
    assert context["scope"]["scope_snapshot_id"] == "scope-123"
    assert context["scope"]["risk_mode"] == "safe_mode"
    assert context["parent_known"][0]["summary"] == "login wall detected at /login"
    assert "do_not_repeat" in context
    assert "result_where" in context and "agent_finish" in context["result_where"]
    assert "references" in context

    task_with_context = {
        "task_id": "task.child",
        "metadata": {"parent_context": context},
    }
    messages = _initial_messages(
        envelope={"agent_role": "subagent", "node_id": "subagent", "node_phase": "subagent", "system_prompt": "worker", "task_prompt": "", "response_contract": {}},
        task=task_with_context,
    )
    user = {
        key: value
        for message in messages
        if message["role"] == "user"
        for key, value in json.loads(message["content"]).items()
    }
    assert user["parent_context"]["task_book"] == "validate the login channel"
    assert user["parent_context"]["parent_known"][0]["summary"] == "login wall detected at /login"


def test_parent_context_inherit_true_includes_more_memory() -> None:
    envelope = {
        "agent_role": "web_asset_intelligence",
        "node_id": "subagent",
        "node_phase": "subagent",
        "system_prompt": "worker",
        "task_prompt": "",
        "response_contract": {},
        "conversation_memory": [
            {"kind": "conclusion", "summary": f"row {index}"}
            for index in range(20)
        ],
    }
    task = {"task_id": "task.parent", "metadata": {}}
    compact = _build_parent_context(envelope, task, inherit_context=False)
    full = _build_parent_context(envelope, task, inherit_context=True)
    assert len(compact["parent_known"]) == 4
    assert len(full["parent_known"]) == 12
    assert full["inherit_context"] is True


def test_spawn_preserves_subagent_role_semantics() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-subrole-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    spawned = client.post(
        f"/engagements/{engagement_id}/agent-graph/agents",
        json={
            "name": "child",
            "task": "probe the login page",
            "agent_role": "subagent",
            "worker_kind": "subagent",
            "actor_id": "operator",
        },
    )
    assert spawned.status_code == 200
    task_id = spawned.json()["result"]["task_id"]
    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    child = next(item for item in runtime["tasks"] if item["task_id"] == task_id)
    assert child["agent_role"] == "subagent"
    assert child["worker_kind"] == "subagent"


def test_run_agent_system_prompt_includes_orchestrator_contract() -> None:
    envelope = {
        "agent_role": "host_pentest",
        "node_id": "l1_service_recheck",
        "node_phase": "l1_service_recheck",
        "system_prompt": "base worker prompt",
        "task_prompt": "",
        "response_contract": {},
    }
    plain = _initial_messages(envelope=envelope, task={"worker_kind": "host_pentest", "metadata": {}})
    assert "bounded orchestrator" not in plain[0]["content"]

    run_agent = _initial_messages(
        envelope=envelope,
        task={"worker_kind": "host_pentest", "metadata": {"host_stage_run_agent": True}},
    )
    content = run_agent[0]["content"]
    assert "persistent Run Agent (bounded orchestrator)" in content
    assert "UI projections" in content
    assert "never duplicate nodes" in content


def test_g15_memory_delete_and_correct() -> None:
    from netsec_control_plane import InMemoryControlPlaneStore

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-memops-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    store.append_event(
        engagement_id,
        event_type="agent_runtime.memory_snapshot_recorded",
        actor="agent_worker",
        payload={
            "schema_version": "netsec.agent_runtime_memory_snapshot/1",
            "task_id": "task-1",
            "worker_kind": "web_surface",
            "status": "completed",
            "summary": "Original conclusion",
            "next_action": "none",
        },
    )
    memory = client.get(f"/engagements/{engagement_id}/conversation-memory").json()
    memory_id = memory["items"][0]["memory_id"]

    corrected = client.post(
        f"/engagements/{engagement_id}/conversation-memory/{memory_id}:correct",
        json={"corrected_summary": "Corrected conclusion after re-check", "actor_id": "operator"},
    )
    assert corrected.status_code == 200
    snapshot = client.get(f"/engagements/{engagement_id}/conversation-memory").json()
    assert any("Corrected conclusion" in item["summary"] for item in snapshot["items"])

    deleted = client.delete(
        f"/engagements/{engagement_id}/conversation-memory/{memory_id}?actor_id=operator&reason=cleanup"
    )
    assert deleted.status_code == 200
    snapshot = client.get(f"/engagements/{engagement_id}/conversation-memory").json()
    assert all(item["memory_id"] != memory_id for item in snapshot["items"])


class _FakeMCPResourceCaller:
    def __init__(self) -> None:
        self.list_calls = 0
        self.reads: list[str] = []

    def list_resources(
        self,
        connector,
        *,
        timeout_seconds: float,
        protocol_version: str,
    ) -> tuple[dict[str, object], ...]:
        self.list_calls += 1
        return (
            {
                "uri": "db://customers/active",
                "name": "Active customers",
                "mimeType": "application/json",
                "description": "read-only customer rows",
            },
        )

    def read_resource(
        self,
        connector,
        resource_uri: str,
        *,
        timeout_seconds: float,
        protocol_version: str,
        max_chars: int,
    ) -> dict[str, object]:
        self.reads.append(resource_uri)
        return {
            "uri": resource_uri,
            "mime_type": "application/json",
            "content": "customer rows",
            "truncated": False,
            "resource_count": 1,
        }


def _approved_mcp_connector(tmp_path: Path) -> LocalMCPConnectorConfigStore:
    mcp_store = LocalMCPConnectorConfigStore(
        config_path=tmp_path / "runtime" / "mcp-connectors.yaml",
        defaults_path=tmp_path / "configs" / "runtime.defaults.yaml",
    )
    return mcp_store


def test_g34_mcp_resources_list_and_read_with_audit(tmp_path: Path) -> None:
    mcp_store = _approved_mcp_connector(tmp_path)
    caller = _FakeMCPResourceCaller()
    client = TestClient(create_app(mcp_connector_store=mcp_store, mcp_resource_caller=caller))
    engagement_id = "eng-mcp-resources-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    client.put(
        "/mcp-connectors/ext-ticketing",
        json={
            "enabled": True,
            "transport": "http",
            "url": "http://127.0.0.1:9900/mcp",
            "risk_level": "low",
            "approval_status": "pending",
            "actor_id": "operator",
        },
    )
    base = f"/engagements/{engagement_id}/mcp-connectors/ext-ticketing"

    blocked = client.post(f"{base}/resources:list", json={"actor_id": "operator"})
    assert blocked.status_code == 200
    assert blocked.json()["status"] == "blocked"
    assert blocked.json()["decision"] == "block"
    assert caller.list_calls == 0

    client.put(
        "/mcp-connectors/ext-ticketing",
        json={
            "enabled": True,
            "transport": "http",
            "url": "http://127.0.0.1:9900/mcp",
            "risk_level": "low",
            "approval_status": "approved",
            "actor_id": "operator",
        },
    )
    dry = client.post(
        f"{base}/resources:list",
        json={"actor_id": "operator", "dry_run": True},
    )
    assert dry.status_code == 200
    assert dry.json()["status"] == "dry_run"
    assert dry.json()["callable"] is True
    assert caller.list_calls == 0

    listed = client.post(
        f"{base}/resources:list",
        json={"actor_id": "operator", "dry_run": False},
    )
    assert listed.status_code == 200
    assert listed.json()["status"] == "listed"
    assert listed.json()["resources"][0]["uri"] == "db://customers/active"
    assert caller.list_calls == 1

    read = client.post(
        f"{base}/resources:read",
        json={
            "resource_uri": "db://customers/active",
            "dry_run": False,
            "actor_id": "operator",
            "reason": "unit test read approved MCP resource",
        },
    )
    assert read.status_code == 200
    assert read.json()["status"] == "read"
    assert read.json()["result"]["content"] == "customer rows"
    assert caller.reads == ["db://customers/active"]

    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    event_types = [event["event_type"] for event in events]
    assert "agent_runtime.mcp_resources_blocked" in event_types
    assert "agent_runtime.mcp_resources_previewed" in event_types
    assert "agent_runtime.mcp_resources_listed" in event_types
    assert "agent_runtime.mcp_resource_read" in event_types


def test_g34_mcp_resources_readable_through_resource_read_uri(tmp_path: Path) -> None:
    mcp_store = _approved_mcp_connector(tmp_path)
    caller = _FakeMCPResourceCaller()
    client = TestClient(create_app(mcp_connector_store=mcp_store, mcp_resource_caller=caller))
    engagement_id = "eng-mcp-resource-read-uri"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    client.put(
        "/mcp-connectors/ext-ticketing",
        json={
            "enabled": True,
            "transport": "http",
            "url": "http://127.0.0.1:9900/mcp",
            "risk_level": "low",
            "approval_status": "approved",
            "actor_id": "operator",
        },
    )
    resource_uri = "db://customers/active"
    netsec_uri = f"netsec://mcp/ext-ticketing/{quote(resource_uri, safe='')}"
    response = client.post(
        f"/engagements/{engagement_id}/resources:read",
        json={
            "actor_id": "operator",
            "uri": netsec_uri,
            "mode": "full",
            "reason": "unit test MCP resource through resource_read",
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert "db://customers/active" in payload["text"]
    assert "customer rows" in payload["text"]
    assert caller.reads == ["db://customers/active"]

    index_response = client.post(
        f"/engagements/{engagement_id}/resources:read",
        json={
            "actor_id": "operator",
            "uri": "netsec://mcp",
            "mode": "full",
            "reason": "unit test MCP connector index",
        },
    )
    assert index_response.status_code == 200
    assert "connector_count" in index_response.json()["text"]
    assert "ext-ticketing" in index_response.json()["text"]


class _FakeSemanticEmbeddingProvider:
    provider_name = "fake-semantic"
    model = "test"
    _SYNONYMS = {
        "database": "sql",
        "query": "injection",
        "tampering": "injection",
        "login": "auth",
        "credential": "auth",
        "password": "auth",
        "brute": "spray",
        "force": "spray",
    }

    def embed_texts(self, texts):
        vectors = []
        for text in texts:
            vector = {"sql": 0.0, "injection": 0.0, "auth": 0.0, "spray": 0.0}
            for token in str(text).lower().split():
                mapped = self._SYNONYMS.get(token, token)
                if mapped in vector:
                    vector[mapped] += 1.0
            vectors.append(tuple(vector.values()))
        return tuple(vectors)


def test_g16_semantic_memory_recall_expands_related_memories(tmp_path: Path) -> None:
    from netsec_control_plane import InMemoryControlPlaneStore

    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            knowledge_embedding_provider=_FakeSemanticEmbeddingProvider(),
        )
    )
    engagement_id = "eng-semantic-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    for task_id, summary in (
        ("task-sql", "SQL injection in username parameter"),
        ("task-brute", "hydra brute force login endpoint"),
    ):
        store.append_event(
            engagement_id,
            event_type="agent_runtime.memory_snapshot_recorded",
            actor="agent_worker",
            payload={
                "schema_version": "netsec.agent_runtime_memory_snapshot/1",
                "task_id": task_id,
                "worker_kind": "web_surface",
                "status": "completed",
                "summary": summary,
                "next_action": "none",
            },
        )

    response = client.post(
        f"/engagements/{engagement_id}/conversation-memory:query",
        json={
            "query": "database query tampering",
            "retrieval_mode": "hybrid",
            "max_items": 10,
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["metrics"]["semantic_recall_used"] is True
    assert payload["metrics"]["retrieval_mode_used"] == "hybrid"
    assert payload["metrics"]["semantic_keyword_hits"] == 0
    assert payload["metrics"]["semantic_expansion_hits"] >= 1
    assert "SQL injection in username parameter" in payload["items"][0]["summary"]


def test_g16_semantic_memory_recall_falls_back_without_provider(tmp_path: Path) -> None:
    from netsec_control_plane import InMemoryControlPlaneStore

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-semantic-fallback"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    store.append_event(
        engagement_id,
        event_type="agent_runtime.memory_snapshot_recorded",
        actor="agent_worker",
        payload={
            "schema_version": "netsec.agent_runtime_memory_snapshot/1",
            "task_id": "task-sql",
            "worker_kind": "web_surface",
            "status": "completed",
            "summary": "SQL injection in username parameter",
            "next_action": "none",
        },
    )
    response = client.post(
        f"/engagements/{engagement_id}/conversation-memory:query",
        json={"query": "SQL injection", "max_items": 10},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["metrics"]["semantic_recall_used"] is False
    assert payload["metrics"]["retrieval_mode_used"] == "keyword"
    assert any("Semantic memory recall is unavailable" in warning for warning in payload["warnings"])
    assert "SQL injection in username parameter" in payload["items"][0]["summary"]

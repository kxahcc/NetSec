from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.capability_telemetry import (  # noqa: E402
    CapabilityTelemetryStore,
    classify_tool_source,
)
from netsec_control_plane.channel_graph import build_channel_graph  # noqa: E402
from netsec_control_plane.learning_loop import (  # noqa: E402
    LearningLoopStore,
    build_learning_recommendations,
)


def _entry(
    *,
    channel_id: str,
    mode: str,
    attempts: int = 1,
    evidence: tuple[str, ...] = (),
) -> SimpleNamespace:
    return SimpleNamespace(
        channel_id=channel_id,
        label=f"label-{channel_id}",
        target=f"https://{channel_id}/",
        status="in_progress",
        verdict="unresolved",
        attempts=tuple(range(attempts)),
        dominant_failure_mode=mode,
        correlation_group="app.example.test",
        evidence_ref_ids=evidence,
        difficulty=SimpleNamespace(tractability="low"),
    )


def test_classify_tool_source() -> None:
    assert classify_tool_source("nmap_scan") == "native"
    assert classify_tool_source("external_mcp:cyberstrike:scan") == "mcp"
    assert classify_tool_source("skill_load") == "skill"
    assert classify_tool_source("knowledge_search") == "knowledge"
    assert classify_tool_source("interaction_start") == "interaction"


def test_telemetry_store_usage_and_funnel(tmp_path: Path) -> None:
    store = CapabilityTelemetryStore(tmp_path / "telemetry.json")
    store.record_tool_usage(
        "eng-1",
        ("nmap_scan", "nmap_scan", "external_mcp:zap:spider", "knowledge_search"),
        phase="web_surface",
    )
    store.record_stage_gate("eng-1", stage="channel_review", passed=False, blocker="work orders missing")
    store.record_stage_gate("eng-1", stage="channel_review", passed=True, blocker="")
    snapshot = store.snapshot("eng-1", channel_entries=(_entry(channel_id="a", mode="waf_blocked"),))
    assert snapshot["by_source"]["native"] == 2
    assert snapshot["by_source"]["mcp"] == 1
    assert snapshot["by_source"]["knowledge"] == 1
    top = {item["tool_id"]: item for item in snapshot["top_tools"]}
    assert top["nmap_scan"]["count"] == 2
    funnel = snapshot["stage_funnel"]
    assert funnel[0]["stage"] == "channel_review"
    assert funnel[0]["passed"] is True
    assert funnel[0]["evaluations"] == 2
    assert snapshot["channel_difficulty_distribution"] == {"low": 1}


def test_learning_recommendations_aggregate_and_attach_evidence(tmp_path: Path) -> None:
    store = LearningLoopStore(tmp_path / "learning.json")
    entries = (
        _entry(channel_id="a", mode="waf_blocked", attempts=3, evidence=("ev:1",)),
        _entry(channel_id="b", mode="waf_blocked", attempts=4, evidence=("ev:2", "ev:3")),
        _entry(channel_id="c", mode="auth_required", attempts=2),
    )
    recommendations = build_learning_recommendations(
        entries,
        engagement_id="eng-1",
    )
    by_mode = {item.failure_mode: item for item in recommendations}
    waf = by_mode["waf_blocked"]
    assert waf.channel_count == 2
    assert waf.attempt_count == 7
    assert "waf-challenge-handling" in waf.suggested_skill_ids
    assert set(waf.evidence_ref_ids) == {"ev:1", "ev:2", "ev:3"}
    assert waf.status == "recommended"
    assert "auth_required" not in by_mode  # below min_channels

    stored = store.replace_recommendations("eng-1", recommendations)
    assert len(stored) == 1
    ignored = store.ignore("eng-1", waf.recommendation_id)
    assert ignored is not None and ignored.status == "ignored"
    assert store.list("eng-1")[0].status == "ignored"


def test_channel_graph_projection() -> None:
    entries = (_entry(channel_id="a", mode="waf_blocked", evidence=("ev:1",)),)
    chain = SimpleNamespace(
        chain_id="chain-1",
        title="pivot to db host",
        status="running",
        steps=(1, 2),
        current_step_id="step-2",
        evidence_refs=("ev:1",),
    )
    agents = (
        {
            "agent_id": "agent-1",
            "label": "web validator",
            "status": "running",
            "agent_role": "host_pentest",
            "channel_id": "a",
        },
    )
    graph = build_channel_graph(
        channel_entries=entries,
        attack_chains=(chain,),
        agent_summaries=agents,
    )
    kinds = {node["kind"] for node in graph["nodes"]}
    assert kinds == {"channel", "chain", "agent"}
    assert any(
        edge["source"] == "a" and edge["target"] == "chain-1" and edge["kind"] == "evidence_link"
        for edge in graph["edges"]
    )
    assert any(
        edge["source"] == "agent-1" and edge["target"] == "a" and edge["kind"] == "working_on"
        for edge in graph["edges"]
    )
    assert graph["node_count"] == 3

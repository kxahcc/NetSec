# -*- coding: utf-8 -*-
"""Host 深测流程必须真正发现并使用已批准的自定义探针规格。

治理页出现一条 approved spec 不算闭环：Host 能力探针 pass 必须能从观测到的
URL/事件里发现它并用受限适配器执行；guidance-only 规格必须被显式跳过。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

import pytest

from netsec_control_plane import app_helpers
from netsec_control_plane import probe_spec_registry as reg
from netsec_control_plane.capability_probe_executor import ProbeOutcome
from netsec_control_plane.store import InMemoryControlPlaneStore
from netsec_control_plane.engagements import EngagementCreateRequest
from netsec_v2_contracts import (
    AgentEvent,
    AssetType,
    HostRunRecord,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)
from netsec_web_intel_agent import DiscoveredAsset


@pytest.fixture()
def probe_registry(tmp_path, monkeypatch):
    monkeypatch.setattr(reg, "CANDIDATES_PATH", tmp_path / "probe-spec-candidates.json")
    monkeypatch.setattr(reg, "PROBE_SPECS_PATH", tmp_path / "probe-specs.yaml")
    reg.PROBE_SPECS_PATH.write_text("schema_version: netsec.probe_specs/1\nspecs: {}\n", encoding="utf-8")
    yield tmp_path
    reg.PROBE_SPECS_PATH.write_text("schema_version: netsec.probe_specs/1\nspecs: {}\n", encoding="utf-8")


class _FakeEvent:
    def __init__(self, payload):
        self.payload = payload


def _seed_approved_specs() -> None:
    executable = {
        "class": "graphql_introspection_http",
        "probe_template": "GET the observed graphql endpoint once and confirm the schema marker.",
        "verdict_markers": ["GRAPHQL_INTROSPECTION_HTTP_CONFIRMED"],
        "category": "info_disclosure",
        "cwe": "CWE-200",
        "risk_level": "low",
        "evidence_standard": "response body contains __schema",
        "reason": "graphql endpoint observed",
        "source_engagement": "eng-probe-flow",
        "url_hint": ["graphql"],
        "executor": {
            "kind": "http_marker",
            "method": "GET",
            "response_markers": ["__schema"],
            "status_codes": [200],
        },
    }
    guidance_only = {
        "class": "manual_graphql_review",
        "probe_template": "Manually inspect the graphql endpoint and record the schema exposure.",
        "verdict_markers": ["MANUAL_GRAPHQL_REVIEW_CONFIRMED"],
        "category": "info_disclosure",
        "cwe": "CWE-200",
        "risk_level": "low",
        "evidence_standard": "operator-reviewed schema exposure",
        "reason": "needs human judgement",
        "source_engagement": "eng-probe-flow",
        "url_hint": ["graphql"],
    }
    reg.process_proposed_specs([_FakeEvent({"proposed_probe_specs": [executable, guidance_only]})])
    for candidate in reg.list_candidates():
        reg.approve_candidate(candidate["candidate_id"])


def test_host_probe_pass_discovers_approved_specs(probe_registry, monkeypatch, tmp_path):
    events, store, host_run, engagement = _probe_flow_fixture(probe_registry, monkeypatch, tmp_path)

    probed: list[tuple[str, str]] = []

    def _fake_probe(spec_key, channel_url, **_kwargs):
        probed.append((spec_key, channel_url))
        return ProbeOutcome(spec_key, channel_url, False, [], "stub probe for discovery test")

    monkeypatch.setattr(app_helpers, "run_class_probe", _fake_probe)

    app_helpers._host_run_capability_probe_pass(
        store=store,
        engagement_id=engagement.engagement_id,
        host_run=host_run,
        events=events,
        force=True,
    )

    keys = {key for key, _url in probed}
    assert "graphql_introspection_http" in keys, "approved bounded spec must be discovered"
    assert "manual_graphql_review" not in keys, "guidance-only spec must never be executed"
    assert any(
        url == "http://target.test/graphql"
        for key, url in probed
        if key == "graphql_introspection_http"
    )


def test_host_probe_pass_records_every_outcome_without_silent_skips(
    probe_registry, monkeypatch, tmp_path
) -> None:
    """A probe that ran and did not confirm, and a spec that was skipped, must
    both leave a record; otherwise "probes never ran" is indistinguishable from
    "probes ran and found nothing" (the 2026-09-13 run had zero probe events)."""

    events, store, host_run, engagement = _probe_flow_fixture(probe_registry, monkeypatch, tmp_path)

    def _fake_probe(spec_key, channel_url, **_kwargs):
        if spec_key == "graphql_introspection_http":
            return ProbeOutcome(
                spec_key,
                channel_url,
                True,
                ["GRAPHQL_INTROSPECTION_HTTP_CONFIRMED"],
                "graphql introspection confirmed",
            )
        return ProbeOutcome(spec_key, channel_url, False, [], "no markers")

    monkeypatch.setattr(app_helpers, "run_class_probe", _fake_probe)
    probed, appended = app_helpers._host_run_capability_probe_pass(
        store=store,
        engagement_id=engagement.engagement_id,
        host_run=host_run,
        events=events,
        force=True,
    )
    assert "graphql_introspection_http" in probed

    records = [
        (event.payload or {})
        for event in store.list_events(engagement.engagement_id)
        if event.event_type == "agent_runtime.capability_probe_executed"
    ]
    assert records, "probe pass must always leave at least one record"
    by_class = {str(record.get("probe_class") or ""): record for record in records}
    assert by_class["graphql_introspection_http"]["outcome"] == "confirmed"
    assert by_class["graphql_introspection_http"]["reason"] == "markers_matched"
    assert by_class["manual_graphql_review"]["outcome"] == "skipped"
    assert "guidance_only" in by_class["manual_graphql_review"]["reason"]
    # Every recorded event names its class and outcome (no anonymous records).
    assert all(record.get("probe_class") for record in records)
    assert all(record.get("outcome") in {"confirmed", "not_confirmed", "skipped"} for record in records)
    assert appended


def test_validation_nodes_probe_before_their_context_is_assembled() -> None:
    """Mechanical reachability: the deterministic probe must run inside the Host
    validation node, before that node's model context is built.

    The 2026-09-13 acceptance run recorded zero ``capability_probe_executed``
    events because the only call sites were gated on a terminal Host run status;
    the run was still mid-flight when it was paused, so the probe pass never
    ran.  This guard keeps the in-run call site wired.
    """

    from netsec_control_plane import app as app_module

    assert {
        "web_existence_validation",
        "web_access_validation",
        "l3_safe_validation",
        "l4_control_validation",
        "l5_impact_validation",
    } <= set(app_module._HOST_PROBE_FIRST_NODES)

    source = (ROOT / "services" / "api" / "netsec_control_plane" / "app.py").read_text(
        encoding="utf-8"
    )
    handler = source.split("def _run_host_stage_framework", 1)[1]
    probe_at = handler.index("_host_run_capability_probe_pass(")
    context_at = handler.index(
        "_build_runtime_task_agent_context(engagement_id, node_task, runtime=runtime)"
    )
    assert probe_at < context_at, "probes must run before the node context is assembled"


def _probe_flow_fixture(probe_registry, monkeypatch, tmp_path):
    """Shared setup: one approved executable spec + one guidance-only spec."""

    _seed_approved_specs()
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-probe-flow", root_domains=("target.test",))
    )
    discovered = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.URL,
                value="http://target.test/graphql",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = discovered.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement.engagement_id)
    host_run = store.create_host_run(
        HostRunRecord(
            run_id="probe-flow-1",
            engagement_id=engagement.engagement_id,
            handoff=PentestHandoff(
                handoff_id="handoff-probe-flow-1",
                source_package_id="pkg-probe-flow-1",
                target=PentestTarget(
                    asset_id=asset_id,
                    host="target.test",
                    url="http://target.test/graphql",
                ),
                approved_asset_ids=(asset_id,),
                scope_snapshot=record.scope_snapshot,
                run_isolation=RunIsolation(
                    run_namespace="probe-flow-1",
                    evidence_namespace="evidence-probe-flow-1",
                    approval_queue_id="approval-probe-flow-1",
                ),
            ),
        ),
        actor="operator",
    )
    events = (
        AgentEvent(
            event_id="evt-probe-flow-1",
            engagement_id=engagement.engagement_id,
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor="embedded_agent_worker",
            run_id=host_run.run_id,
            payload={
                "tool_result_envelopes": [
                    {
                        "tool_id": "curl_http_probe",
                        "summary": "HTTP 200 for graphql endpoint",
                        "request_arguments": {"url": "http://target.test/graphql"},
                    }
                ]
            },
        ),
    )
    monkeypatch.chdir(tmp_path)
    return events, store, host_run, engagement

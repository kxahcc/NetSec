from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _append_web_access_refs_from_tool_record,
    _append_web_existence_refs_from_tool_record,
    _host_stage_command_primitive_refs,
    _derive_web_access_refs_from_tool_evidence,
    _derive_web_existence_refs_from_tool_evidence,
)
from netsec_v2_contracts import EvidenceType  # noqa: E402


def _tool_ev(event_id, tool_id, summary, run_id="run-1"):
    return SimpleNamespace(
        event_id=event_id, run_id=run_id,
        event_type="agent_runtime.tool_call_completed",
        payload={"tool_id": tool_id, "summary": summary},
    )


def _envelope_ev(event_id, envelopes, run_id="run-1"):
    return SimpleNamespace(
        event_id=event_id, run_id=run_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={"tool_result_envelopes": envelopes},
    )


def test_command_primitive_refs_exclude_session_only_evidence() -> None:
    # A session alone is access, not command execution; only callback/readback
    # prove the command ran. The derivation must not conflate them.
    refs = (
        SimpleNamespace(evidence_id="ev-cb", evidence_type=EvidenceType.CALLBACK),
        SimpleNamespace(evidence_id="ev-rb", evidence_type=EvidenceType.READBACK),
        SimpleNamespace(evidence_id="ev-sess", evidence_type=EvidenceType.SESSION),
    )
    derived = _host_stage_command_primitive_refs(refs, (), "run-1")
    assert "ev-cb" in derived
    assert "ev-rb" in derived
    assert "ev-sess" not in derived


def _sqli_env():
    return {
        "tool_id": "kali_bash_exec",
        "command": "curl http://x/sqli/?id=1",
        "summary": "SQLI_ROW_READBACK_CONFIRMED rows=2",
        "request_arguments": {"url": "http://x/sqli/?id=1"},
        "evidence_refs": [{"evidence_id": "ev_sqli_1"}],
        "artifact_refs": [],
    }


def test_ffuf_modules_produce_distinct_existence_refs():
    events = (_tool_ev("e2", "ffuf_content_discovery", "brute [Status: 200, Size: 1] captcha [Status: 200, Size: 2]"),)
    refs = _derive_web_existence_refs_from_tool_evidence(events, "run-1")
    assert len(refs) >= 2
    assert any(":brute:200" in r for r in refs)
    assert any(":captcha:200" in r for r in refs)

def test_derived_refs_anchor_on_the_evidence_id_not_the_event_id() -> None:
    """r21: the platform derived ``web_access:<event_id>:…`` while the judge cited
    ``web_access:<evidence_id>:…`` -- two id spaces, so no citation resolved to an
    artifact.  The evidence id is what carries artifact + hash + target binding.
    """

    from netsec_control_plane.claim_registry import platform_ref_evidence_id

    envelope = {
        "tool_id": "curl_http_probe",
        "summary": "HTTP/1.1 200 OK",
        "request_arguments": {"load_cookie_jar_path": "/tmp/browser-session.json"},
        "evidence_refs": [{"evidence_id": "ev_tool_abc123"}],
    }
    refs: list[str] = []
    _append_web_access_refs_from_tool_record(envelope, "evt_999", refs)
    assert refs == ["web_access:ev_tool_abc123:curl_http_probe:200"], refs
    assert platform_ref_evidence_id(refs[0]) == "ev_tool_abc123"

    existence: list[str] = []
    _append_web_existence_refs_from_tool_record(envelope, "evt_999", existence)
    assert existence == ["web_existence:ev_tool_abc123:curl_http_probe:200"], existence

    # A compact record without an evidence id keeps the old anchor, so nothing
    # regresses for producers that do not carry one.
    compact: list[str] = []
    _append_web_access_refs_from_tool_record(
        {
            "tool_id": "httpx",
            "summary": "HTTP/2 200",
            "request_arguments": {"browser_session_id": "browser_123"},
        },
        "evt_999",
        compact,
    )
    assert compact == ["web_access:evt_999:httpx:200"], compact


def test_web_access_refs_reject_bare_reachability_evidence():
    events = (
        _tool_ev("e1", "curl_http_probe", "HTTP/1.1 200 OK\n<html>real content</html>"),
        _tool_ev("e2", "curl_http_probe", "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic"),
        _tool_ev("e3", "curl_http_probe", "HTTP/1.1 404 Not Found"),
        _tool_ev("e4", "httpx", "HTTP/2 503 Service Unavailable"),
    )
    refs = _derive_web_access_refs_from_tool_evidence(events, "run-1")
    assert refs == ()


def test_web_access_refs_require_a_session_or_specialist_validation():
    session_envelope = {
        "tool_id": "curl_http_probe",
        "summary": "HTTP/1.1 200 OK\nauthenticated module",
        "request_arguments": {"load_cookie_jar_path": "/tmp/browser-session.json"},
        "evidence_refs": [{"evidence_id": "ev_tool_session"}],
    }
    refs: list[str] = []
    _append_web_access_refs_from_tool_record(session_envelope, "evt_session", refs)
    assert refs == ["web_access:ev_tool_session:curl_http_probe:200"]

    specialist = {
        "tool_id": "sqlmap_safe_probe",
        "status": "success",
        "summary": "injectable parameter confirmed",
        "evidence_refs": [{"evidence_id": "ev_tool_sqlmap"}],
    }
    refs = []
    _append_web_access_refs_from_tool_record(specialist, "evt_sqlmap", refs)
    assert refs == ["web_access:ev_tool_sqlmap:sqlmap_safe_probe:success"]


def test_web_access_projection_uses_derived_refs_when_worker_omits_them():
    from netsec_control_plane.app import _host_stage_tool_loop_worker_report_projection

    task = SimpleNamespace(
        metadata={"source": "host_stage_langgraph_materializer", "host_stage_node": "web_access_validation"},
        phase="web_access_validation",
        host_run_id="run-1",
    )
    request = SimpleNamespace(
        status="completed",
        summary="probed channels",
        thought_summary="",
        chosen_action="",
        turn_index=2,
        next_action="",
        failure_attribution={"blockers": ()},
        repair_actions=(),
        llm_message=None,
        evidence_judgements=(),
        evidence_refs=(),
    )
    progress: dict = {}
    derived_refs = {
        "web_access_refs": ("web_access:e1:curl_http_probe:200",),
    }
    report = _host_stage_tool_loop_worker_report_projection(task, request, progress, derived_refs)
    assert report["status"] == "completed"

    # Without the derived refs the same report must stay deferred.
    report_no_derived = _host_stage_tool_loop_worker_report_projection(task, request, progress, {})
    assert report_no_derived["status"] == "deferred"
    assert "web_access_refs_missing" in report_no_derived["blockers"]

def test_derive_candidate_findings_from_web_surface_is_generic():
    from netsec_control_plane.app_helpers import _derive_candidate_findings_from_web_surface
    from netsec_v2_contracts import WebSurface

    surface = WebSurface(
        login_interfaces=("https://example.test/login",),
        admin_interfaces=("https://example.test/admin",),
        upload_endpoints=("https://example.test/upload",),
        api_endpoints=("https://example.test/api/v1",),
        exposure_signals=("server: Apache/2.4.25",),
        technologies=("Apache HTTP Server:2.4.25", "PHP"),
        waf="Cloudflare",
        cdn="Cloudflare",
    )
    findings = _derive_candidate_findings_from_web_surface(surface)
    cats = {f.category for f in findings}
    assert "auth" in cats
    assert "access_control" in cats
    assert "file_upload" in cats
    assert "info_disclosure" in cats
    assert "technology" not in cats
    assert "security_misconfiguration" not in cats
    assert not any(f.channel_type in {"technology", "waf", "cdn"} for f in findings)
    # Generic derivation must not embed target-specific module names.
    assert not any("dvwa" in f.title.lower() for f in findings)

    # Fingerprints are context for hypothesis generation, not proof
    # obligations. They remain on the surface object for L2 and reporting.
    assert surface.technologies == ("Apache HTTP Server:2.4.25", "PHP")
    assert surface.waf == "Cloudflare"
    assert surface.cdn == "Cloudflare"


def test_host_progress_uses_post_gate_judgements() -> None:
    """A progress projection must not resurrect a downgraded model verdict."""

    import json

    from netsec_control_plane.agent_runtime import AgentRuntimeTask
    from netsec_control_plane.app import _host_stage_progress_from_tool_loop_turn
    from netsec_control_plane.app_models import AgentToolLoopTurnRequest

    task = AgentRuntimeTask(
        task_id="task-judge",
        engagement_id="eng-1",
        agent_role="host_pentest",
        title="Host evidence judge",
        objective="Judge evidence",
        status="running",
        phase="host_evidence_judge",
        worker_kind="host_pentest",
        host_run_id="run-1",
        metadata={"host_stage_run_agent": True, "host_stage_node": "host_evidence_judge"},
    )
    request = AgentToolLoopTurnRequest(
        actor_id="worker",
        turn_index=1,
        llm_message={
            "role": "assistant",
            "content": json.dumps(
                {
                    "evidence_judgements": [
                        {
                            "channel_id": "channel-1",
                            "status": "accepted",
                            "evidence_shape": "credential_accepted",
                        }
                    ]
                }
            ),
        },
        evidence_judgements=(
            {
                "channel_id": "channel-1",
                "status": "needs_evidence",
                "evidence_shape": "credential_accepted",
                "missing": ["target_bound_ref"],
            },
        ),
        status="deferred",
        summary="Evidence replay downgraded the claim",
        next_action="read the cited evidence",
    )

    progress = _host_stage_progress_from_tool_loop_turn(
        task=task,
        node_id="host_evidence_judge",
        request=request,
        turn_id="turn-1",
        source_event_id="event-1",
    )
    statuses = {
        str(row.get("channel_id")): str(row.get("status"))
        for row in progress["evidence_judgements"]
    }
    assert statuses == {"channel-1": "needs_evidence"}


def test_host_progress_records_successful_form_login_as_credential_evidence() -> None:
    """A successful login tool fact must survive into later node state."""

    from netsec_control_plane.agent_runtime import AgentRuntimeTask
    from netsec_control_plane.app import _host_stage_progress_from_tool_loop_turn
    from netsec_control_plane.app_models import AgentToolLoopTurnRequest
    from netsec_v2_contracts import (
        EvidenceReference,
        EvidenceStage,
        EvidenceType,
        TargetBinding,
        ToolResultEnvelope,
    )

    task = AgentRuntimeTask(
        task_id="task-login",
        engagement_id="eng-1",
        agent_role="host_pentest",
        title="Host channel review",
        objective="Review channels",
        status="running",
        phase="web_attack_channel_review",
        worker_kind="host_pentest",
        host_run_id="run-1",
        metadata={"host_stage_run_agent": True, "host_stage_node": "web_attack_channel_review"},
    )
    evidence = EvidenceReference(
        evidence_id="ev_login",
        stage=EvidenceStage.HOST_PENTEST,
        target_binding=TargetBinding(asset_id="asset-1"),
        artifact_uri="artifacts/login.json",
        evidence_type=EvidenceType.SESSION,
    )
    envelope = ToolResultEnvelope(
        envelope_id="toolenv_login",
        tool_id="web_login_form",
        status="success",
        result_preview='{"outcome":"established","session_id":"browser_1"}',
        evidence_refs=(evidence,),
    )
    request = AgentToolLoopTurnRequest(
        actor_id="worker",
        turn_index=1,
        llm_message={"role": "assistant", "content": "login established"},
        tool_result_envelopes=(envelope,),
        status="running",
    )

    progress = _host_stage_progress_from_tool_loop_turn(
        task=task,
        node_id="web_attack_channel_review",
        request=request,
        turn_id="turn-1",
        source_event_id="event-1",
    )

    assert progress["credential_accepted_refs"] == ["ev_login"]


def test_l3_does_not_reuse_prior_candidate_refs_as_new_outputs() -> None:
    """L3 candidates must be emitted by the L3 turn, not inherited from state."""

    from netsec_control_plane.agent_runtime import AgentRuntimeTask
    from netsec_control_plane.app_helpers import _derive_l3_candidate_refs
    from netsec_control_plane.app_models import AgentToolLoopTurnRequest

    task = AgentRuntimeTask(
        task_id="task-l3",
        engagement_id="eng-1",
        agent_role="host_pentest",
        title="L3 safe validation",
        objective="Validate channels",
        status="running",
        phase="l3_safe_validation",
        worker_kind="host_pentest",
        host_run_id="run-1",
        metadata={"host_stage_run_agent": True, "host_stage_node": "l3_safe_validation"},
    )
    request = AgentToolLoopTurnRequest(actor_id="worker", turn_index=1)

    assert _derive_l3_candidate_refs(
        node_id="l3_safe_validation",
        task=task,
        parsed_content={},
        metadata={"l3_candidate_refs": ["cand_prior_surface"]},
        request=request,
    ) == ()

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.route_engagements_misc import _external_mcp_skip_reasons  # noqa: E402


def _fake_mcp_store(connectors=()):
    return SimpleNamespace(
        response=lambda: SimpleNamespace(connectors=connectors)
    )


def _connector(enabled=True, approved=True, configured=True):
    return SimpleNamespace(
        enabled=enabled,
        approval_status="approved" if approved else "pending",
        availability="configured" if configured else "missing",
        server_id="cve",
    )


def test_external_mcp_skip_reason_when_local_cve_satisfies() -> None:
    snapshot = {
        "by_source": {"native": 3},
        "top_tools": [{"tool_id": "cve_lookup"}, {"tool_id": "curl_http_probe"}],
    }
    reasons = _external_mcp_skip_reasons(snapshot, _fake_mcp_store((_connector(),)))
    assert reasons == [
        "external_mcp_not_used: local cve_lookup/knowledge satisfied the "
        "fingerprint-to-CVE and intelligence need for this run"
    ]


def test_external_mcp_skip_reason_when_no_lookup_required() -> None:
    snapshot = {
        "by_source": {"native": 2},
        "top_tools": [{"tool_id": "curl_http_probe"}],
    }
    reasons = _external_mcp_skip_reasons(snapshot, _fake_mcp_store((_connector(),)))
    assert any("no target-derived CVE/OSINT/GitHub lookups" in r for r in reasons)


def test_external_mcp_no_skip_when_used_or_unapproved() -> None:
    used = {"by_source": {"external_mcp": 1}, "top_tools": []}
    assert _external_mcp_skip_reasons(used, _fake_mcp_store((_connector(),))) == []
    unapproved = {"by_source": {"native": 1}, "top_tools": [{"tool_id": "cve_lookup"}]}
    assert _external_mcp_skip_reasons(unapproved, _fake_mcp_store((_connector(approved=False),))) == []


def test_findings_markdown_uses_readable_evidence_numbers_not_raw_ids() -> None:
    """A citation is a number everywhere in the document, and the id lives in the index.

    Numbering moved from the findings block to the report as a whole (`_with_evidence_index`):
    the remediation and asset sections were printing the platform's own 90-character id, and
    two sections numbering independently meant the same id had two numbers.
    """

    from netsec_control_plane.reporting import (
        ReportSection,
        _markdown_findings_blocks,
        _with_evidence_index,
    )

    section = ReportSection(
        section_id="vulnerability_findings",
        title="Findings",
        summary="",
        items=(
            {
                "title": "SQL Injection",
                "category": "sqli",
                "risk_level": "high",
                "evidence_ids": ["evidence_web_surface_run1_httpx_a1", "ev_tool_7e80bf40ebe8f6771029d476"],
                "verified": True,
            },
            {
                "title": "Reflected XSS",
                "category": "xss",
                "risk_level": "medium",
                "evidence_ids": ["ev_tool_7e80bf40ebe8f6771029d476"],
                "verified": False,
            },
        ),
    )
    lines = _markdown_findings_blocks(section, response_language="zh-CN")
    report = SimpleNamespace(response_language="zh-CN", sections=(section,))
    text = "\n".join(_with_evidence_index(lines, report))

    assert "证据 1、证据 2" in text
    assert "证据 2" in text
    body, _, index = text.partition("## 证据索引")
    assert "evidence_web_surface_run1_httpx_a1" not in body and "ev_tool_7e80bf40ebe8f6771029d476" not in body
    assert "evidence_web_surface_run1_httpx_a1" in index and "ev_tool_7e80bf40ebe8f6771029d476" in index


def test_readable_results_dossier_hands_the_writer_the_rows_own_rating() -> None:
    from netsec_control_plane.app import _readable_results_dossier

    dossier = {
        "project_name": "demo",
        "confirmed_count": 1,
        "highest_risk": "high",
        "targets": ["example.test"],
        "scope": {},
        "proof_channels": [],
        "submission_rows": [],
        "workspace_state": {},
        "evidence_number_map": {"ev_1": 1},
        "judgement_rows": [],
        "verified_findings": [
            {
                "finding_id": "f1",
                "title": "SQL Injection",
                "category": "sqli",
                "category_label": "SQL 注入",
                "cwe": "CWE-89",
                "risk_level": "high",
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "target": "http://example.test",
                "param": "id",
                "method": "GET",
                "verified": True,
                "evidence_ids": ["ev_1"],
                "description": "sqli",
                "impact": "data leak",
                "poc": "id=1",
                "repro": "id=1",
                "test_tool": "sqlmap",
                "remediation": "parameterize",
            }
        ],
        "candidate_findings": [],
    }
    readable = _readable_results_dossier(dossier)
    confirmed = readable["已确认漏洞"]
    assert confirmed
    # The row's own stated rating reaches the writer; the platform no longer
    # supplies a class baseline for it to adjust (I6.1).
    assert "7.5" in str(confirmed[0].get("已声明的 CVSS", ""))
    assert "CVSS:3.1" in str(confirmed[0].get("已声明的 CVSS", ""))
    assert confirmed[0].get("已声明的风险等级") == "high"


def test_cvss31_vector_shape_validation() -> None:
    from netsec_control_plane.app import _valid_cvss31_vector

    assert _valid_cvss31_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N") is True
    assert _valid_cvss31_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N") is True
    assert _valid_cvss31_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N") is False
    assert _valid_cvss31_vector("AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N") is False
    assert _valid_cvss31_vector("") is False


def _seed_engagement(client, eng_id: str) -> str:
    response = client.post(
        "/engagements",
        json={"engagement_id": eng_id, "root_domains": ["example.test"], "risk_mode": "manual_review"},
    )
    assert response.status_code == 200, response.text
    ingested = client.post(
        f"/engagements/{eng_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                }
            ]
        },
    )
    assert ingested.status_code == 200, ingested.text
    asset_id = ingested.json()["assets"][0]["asset_id"]
    approved = client.post(
        f"/engagements/{eng_id}/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    assert approved.status_code == 200, approved.text
    probed = client.post(
        f"/engagements/{eng_id}/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    assert probed.status_code == 200, probed.text
    prepared = client.post(
        f"/engagements/{eng_id}/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    assert prepared.status_code == 200, prepared.text
    return asset_id


def test_capability_usage_summary_counts_enhancement_events() -> None:
    from netsec_control_plane.reporting import _capability_usage_summary

    events = [
        SimpleNamespace(event_type="agent_runtime.tool_call_completed"),
        SimpleNamespace(event_type="agent_runtime.resource_read"),
        SimpleNamespace(event_type="external_mcp.tool_call_completed"),
        SimpleNamespace(event_type="agent_runtime.knowledge_retrieved"),
        SimpleNamespace(event_type="agent_context.skills_selected"),
        SimpleNamespace(event_type="cve_intel.looked_up"),
    ]
    summary = _capability_usage_summary(events)
    assert summary["tool_call_completed_count"] == 1
    assert summary["resource_read_count"] == 1
    assert summary["external_mcp_tool_call_completed_count"] == 1
    assert summary["knowledge_retrieved_count"] == 1
    assert summary["skills_selected_count"] == 1
    assert summary["cve_lookup_count"] == 1


def test_failed_host_run_and_open_obligations_make_results_partial() -> None:
    from netsec_control_plane.reporting import _report_partial_state

    partial = _report_partial_state(
        (
            SimpleNamespace(
                run_id="host-run-failed",
                status="failed",
                last_message="claim judge output was truncated",
            ),
        ),
        (
            {
                "event_type": "host.agent_turn.completed",
                "payload": {
                    "terminal_status": "failed",
                    "obligations": {
                        "obligation:one": {
                            "id": "obligation:one",
                            "status": "pending",
                        }
                    },
                },
            },
        ),
    )

    assert partial["is_partial"] is True
    assert "ended failed" in partial["partial_reason"]
    assert "1 Host obligation(s) remain open" in partial["partial_reason"]


def test_failed_fork_ancestor_does_not_make_successful_result_partial() -> None:
    from netsec_control_plane.reporting import _report_partial_state

    partial = _report_partial_state(
        (
            SimpleNamespace(
                run_id="host-run-failed-parent",
                status="failed",
                last_message="the branch was repaired",
            ),
            SimpleNamespace(
                run_id="host-run-successful-child",
                status="succeeded",
                last_message="coverage complete",
            ),
        ),
        (
            {
                "event_type": "host.session.forked",
                "payload": {
                    "source_host_run_id": "host-run-failed-parent",
                    "forked_host_run_id": "host-run-successful-child",
                },
            },
        ),
    )

    assert partial["is_partial"] is False
    assert partial["partial_reason"] == ""


def test_failed_diagnostic_sibling_fork_is_superseded_by_successful_branch() -> None:
    from netsec_control_plane.reporting import _report_partial_state

    partial = _report_partial_state(
        (
            SimpleNamespace(
                run_id="host-run-source",
                status="succeeded",
                last_message="source complete",
            ),
            SimpleNamespace(
                run_id="host-run-failed-sibling",
                status="failed",
                last_message="diagnostic branch stopped",
            ),
            SimpleNamespace(
                run_id="host-run-successful-sibling",
                status="succeeded",
                last_message="final branch complete",
            ),
        ),
        (
            {
                "event_type": "host.session.forked",
                "payload": {
                    "source_host_run_id": "host-run-source",
                    "forked_host_run_id": "host-run-failed-sibling",
                },
            },
            {
                "event_type": "host.session.forked",
                "payload": {
                    "source_host_run_id": "host-run-source",
                    "forked_host_run_id": "host-run-successful-sibling",
                },
            },
        ),
    )

    assert partial["is_partial"] is False
    assert partial["partial_reason"] == ""


def test_successful_target_supersedes_older_terminal_attempts_for_same_target() -> None:
    from netsec_control_plane.reporting import _report_partial_state

    def _run(run_id: str, status: str) -> SimpleNamespace:
        return SimpleNamespace(
            run_id=run_id,
            status=status,
            last_message="historical attempt",
            handoff=SimpleNamespace(
                target=SimpleNamespace(
                    asset_id="asset-1",
                    url="http://target.test/",
                    host="target.test",
                    port=80,
                )
            ),
        )

    partial = _report_partial_state(
        (
            _run("old-failed", "failed"),
            _run("old-cancelled", "cancelled"),
            _run("final-success", "succeeded"),
        ),
        (),
    )

    assert partial["is_partial"] is False
    assert partial["partial_reason"] == ""


def test_unresolved_target_attempt_keeps_project_report_partial() -> None:
    from netsec_control_plane.reporting import _report_partial_state

    def _run(run_id: str, status: str, asset_id: str) -> SimpleNamespace:
        return SimpleNamespace(
            run_id=run_id,
            status=status,
            last_message="different target",
            handoff=SimpleNamespace(
                target=SimpleNamespace(
                    asset_id=asset_id,
                    url=f"http://{asset_id}.test/",
                    host=f"{asset_id}.test",
                    port=80,
                )
            ),
        )

    partial = _report_partial_state(
        (
            _run("asset-one-failed", "failed", "asset-one"),
            _run("asset-two-success", "succeeded", "asset-two"),
        ),
        (),
    )

    assert partial["is_partial"] is True
    assert "asset-one-failed" in partial["partial_reason"]


def test_process_stats_counts_tool_outcomes_not_lifecycle_events() -> None:
    from netsec_control_plane.reporting import _process_stats_section

    events = [
        SimpleNamespace(
            event_type="agent_runtime.tool_call_started",
            payload={"worker_kind": "host_pentest"},
        ),
        SimpleNamespace(
            event_type="agent_runtime.tool_call_completed",
            payload={"worker_kind": "host_pentest"},
        ),
        SimpleNamespace(
            event_type="agent_runtime.tool_call_failed",
            payload={"worker_kind": "host_pentest"},
        ),
        SimpleNamespace(
            event_type="agent_runtime.model_call_completed",
            payload={
                "worker_kind": "report_writer",
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 20,
                    "cached_prompt_tokens": 80,
                    "uncached_prompt_tokens": 20,
                },
            },
        ),
    ]

    section = _process_stats_section(tuple(events), response_language="en-US")
    by_stage = {item["stage"]: item for item in section.items}

    assert by_stage["stage2_host"]["tool_call_count"] == 2
    assert by_stage["reporting"]["model_call_count"] == 1
    assert by_stage["reporting"]["prompt_tokens"] == 100
    assert by_stage["reporting"]["completion_tokens"] == 20
    assert by_stage["reporting"]["total_tokens"] == 120
    assert by_stage["reporting"]["cache_hit_rate"] == 0.8
    assert by_stage["reporting"]["estimated_cost_usd"] >= 0.0


def test_project_report_stage_rollup_keeps_no_body_when_the_writer_is_off(monkeypatch) -> None:
    """The rollup readings reach the report; the body stays empty without a model.

    ``NETSEC_REPORT_NARRATIVE=0`` means "do not ask the writer", so there is no body --
    and, since 2026-09-20, no platform-authored substitute either: the draft is persisted
    with an empty narrative and no markdown, which is the state the console already words
    as "报告正文尚未生成" and the export repeats as "报告尚未生成".
    """

    monkeypatch.setenv("NETSEC_REPORT_NARRATIVE", "0")
    client = TestClient(create_app())
    eng_id = "eng-report-maturity-1"
    _seed_engagement(client, eng_id)

    live = client.get(f"/engagements/{eng_id}/report?view=live")
    assert live.status_code == 200, live.text
    payload = live.json()
    sections = {section["section_id"]: section for section in payload["sections"]}
    assert "stage_reports" in sections, list(sections)
    assert sections["stage_reports"]["items"], "project report should roll up stage reports"
    # F19: the "why did this run look like this" readings have to reach the report
    # too, not only the side tools -- a reading nobody publishes is a reading the
    # operator cannot use, and a *missing* zero is not the same as a measured zero.
    metrics = payload["metrics"]
    for key in (
        "model_route_decision_count",
        "model_proposal_recovered_count",
        "platform_limitation_total",
        "platform_limitation_counts",
        "tool_failure_count",
        "tool_failure_repaired_count",
        "tool_failure_repeated_count",
        "tool_failure_no_retry_count",
        "tool_failure_repaired_ratio",
        "tool_failure_by_class",
        "tool_failure_class_mismatch_count",
        "artifact_read_count",
        "artifact_read_resolved_count",
        "artifact_read_resolvable_ratio",
        "artifact_read_by_form",
        "dialect_rows_seen",
        "dialect_rows_illegal",
        "dialect_normalization_rate",
    ):
        assert key in metrics, key

    draft = client.post(
        f"/engagements/{eng_id}/reports:draft",
        json={"actor_id": "operator", "response_language": "en-US", "note": "maturity"},
    )
    assert draft.status_code == 200, draft.text
    draft_payload = draft.json()
    assert draft_payload["lifecycle_status"] == "draft"
    assert draft_payload["narrative"] == ""
    assert draft_payload["markdown"] == ""



def test_summary_section_reflects_completed_stages_and_l5_risk() -> None:
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from netsec_control_plane.reporting import _summary_section
    from netsec_control_plane.store import AgentEventView

    finding = SimpleNamespace(severity_signal="medium")
    events = (
        AgentEventView(
            event_id="evt_1",
            event_type="web_surface.assessed",
            actor="system",
            created_at=datetime.now(timezone.utc),
        ),
    )
    host_runs = (object(),)
    host_validation = (
        {
            "task_id": "task",
            "status": "completed",
            "proof_refs": ["l5_impact:config-source-disclosure"],
            "summary": "L5 impact proven",
        },
    )
    section = _summary_section((finding,), host_validation, events, host_runs=host_runs)
    row = section.items[0]
    assert row["stage1_asm_completed"] is True
    assert row["stage2_host_started"] is True
    assert row["highest_risk_level"] == "high"
    assert row["confirmed_finding_count"] == 1



def test_host_validation_rows_carry_structured_fields() -> None:
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from netsec_control_plane.reporting import _host_validation_findings
    from netsec_control_plane.store import AgentEventView

    candidate = SimpleNamespace(
        finding_id="candidate:dvwa-config-backup",
        title="Config backup credential exposure",
        category="info_disclosure",
        severity_signal="high",
        url="http://192.168.78.1:9100/config/config.inc.php.bak",
        param="",
        method="GET",
    )
    events = (
        AgentEventView(
            event_id="evt_h",
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor="host",
            created_at=datetime.now(timezone.utc),
            payload={
                "task_id": "task.host",
                "status": "completed",
                "summary": "L5 impact proven: GET /config/config.inc.php.bak returned 200 with plaintext creds.",
                "metadata": {"l5_impact_refs": ["l5_impact:candidate:dvwa-config-backup"]},
            },
        ),
    )
    rows = _host_validation_findings(events, candidate_findings=(candidate,))
    assert rows, "expected one host validation row"
    row = rows[0]
    assert row["title"] == "Config backup credential exposure"
    assert row["category"] == "info_disclosure"
    # The CWE column is the model's mapping.  Nothing mapped this row, so it is
    # empty and the report says "not stated" instead of a class table's guess.
    assert row["cwe"] == ""
    assert row["risk_level"] == "high"
    assert "GET /config/config.inc.php.bak" in row["poc"]


def test_host_validation_splits_multiple_evidence_ids_from_one_proof_ref() -> None:
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from netsec_control_plane.reporting import _host_validation_findings
    from netsec_control_plane.store import AgentEventView

    candidate = SimpleNamespace(
        finding_id="candidate:dvwa-sqli",
        title="SQL injection in the id parameter",
        category="sqli",
        severity_signal="high",
        url="http://target.test/item?id=1",
        param="id",
        method="GET",
    )
    event = AgentEventView(
        event_id="evt-multi-evidence",
        event_type="agent_runtime.tool_loop_turn_recorded",
        actor="host",
        created_at=datetime.now(timezone.utc),
        payload={
            "task_id": "task.host",
            "status": "completed",
            "summary": "GET /item?id=1' returned a database error and UNION readback.",
            "metadata": {
                "l4_control_refs": [
                    {
                        "id": "l4_control:sqli",
                        "channel_finding_id": "candidate:dvwa-sqli",
                        "class": "sqli",
                        "endpoint": "http://target.test/item?id=1",
                        "method": "GET",
                        "parameter": "id",
                        "evidence_ref": "ev_tool_error,ev_tool_union",
                    }
                ],
            },
        },
    )

    rows = _host_validation_findings((event,), candidate_findings=(candidate,))

    assert rows[0]["evidence_refs"] == ["ev_tool_error", "ev_tool_union"]


def test_web_finding_marked_verified_by_host() -> None:
    from types import SimpleNamespace

    from netsec_control_plane.reporting import _finding_section

    finding = SimpleNamespace(
        finding_id="candidate:dvwa-config-backup",
        title="Config backup credential exposure",
        category="info_disclosure",
        severity_signal="high",
        stage_cap="l3_candidate",
        url="http://192.168.78.1:9100/config/config.inc.php.bak",
        param="",
        method="GET",
        validation_plan={"tool": "curl_http_probe", "command": "curl -i http://192.168.78.1:9100/config/config.inc.php.bak"},
        evidence_refs=(),
    )
    host_rows = (
        {
            "proof_refs": ["l5_impact:candidate:dvwa-config-backup"],
            "summary": "L5 impact proven: GET /config/config.inc.php.bak returned 200.",
        },
    )
    section = _finding_section((finding,), host_validation_findings=host_rows)
    item = section.items[0]
    assert item["verified_by_host"] is True
    assert item["host_proof_refs"] == ["l5_impact:candidate:dvwa-config-backup"]
    assert "curl -i http://192.168.78.1:9100/config/config.inc.php.bak" in item["repro"]
def test_judgement_section_includes_machine_verdict() -> None:
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from netsec_control_plane.reporting import _judgement_section
    from netsec_control_plane.store import AgentEventView

    scope = SimpleNamespace(proof_channels=("http://oracle.test/submit",))
    events = (
        AgentEventView(
            event_id="evt_v",
            event_type="agent_runtime.benchmark_verdict",
            actor="system",
            created_at=datetime.now(timezone.utc),
            payload={
                "proof_channel": "http://oracle.test/submit",
                "status": True,
                "message": "Outbound service successful",
                "source": "proof_service_done",
            },
        ),
    )
    section = _judgement_section(scope, events)
    judgement_items = []
    for item in section.items:
        judgement_items.extend(item.get("judgements") or [])
    assert any("机器判定（权威）" in str(item.get("summary") or "") for item in judgement_items)
    assert any(item.get("authoritative") is True for item in judgement_items)
    assert any(item.get("status") == "completed" for item in judgement_items)


def test_judgement_section_reads_host_judge_without_external_channel() -> None:
    from datetime import datetime, timezone

    from netsec_control_plane.reporting import _judgement_section
    from netsec_control_plane.store import AgentEventView

    accepted_id = "obligation:sqli:rev-1"
    refuted_id = "obligation:xss:rev-1"
    event = AgentEventView(
        event_id="evt-host-judged",
        event_type="host.evidence.judged",
        actor="host_target_agent",
        created_at=datetime.now(timezone.utc),
        payload={
            "terminal_status": "finished",
            "turn_index": 12,
            "obligations": [
                {"id": accepted_id, "status": "accepted"},
                {"id": refuted_id, "status": "refuted"},
            ],
            "evidence_judgements": [
                {
                    "claim_id": accepted_id,
                    "channel_id": accepted_id,
                    "status": "accepted",
                    "claim_kind": "hypothesis",
                    "class": "sqli",
                    "target": "http://target.test/item?id=1",
                    "evidence_shape": "readback",
                    "evidence_refs": ["ev-readback"],
                    "reason": "the selected backend row was read back",
                },
                {
                    "claim_id": refuted_id,
                    "channel_id": refuted_id,
                    "status": "refuted",
                    "claim_kind": "hypothesis",
                    "class": "xss",
                    "target": "http://target.test/search",
                    "evidence_shape": "response_bound",
                    "evidence_refs": ["ev-control"],
                    "reason": "the control value was encoded",
                    "counterexample": {
                        "request": "GET /search?q=<script>",
                        "observed_result": "the payload was HTML encoded",
                        "evidence_refs": ["ev-control"],
                    },
                },
            ],
        },
    )

    section = _judgement_section(
        SimpleNamespace(proof_channels=()),
        (event,),
    )
    rows = [
        row
        for item in section.items
        for row in (item.get("judgements") or ())
    ]
    assert {row["claim_id"] for row in rows} == {accepted_id, refuted_id}
    assert "未声明外部证明通道" in section.summary
    assert "2 条 Host/Judge 判定结果" in section.summary


def test_host_mission_report_includes_web_assessment_context(monkeypatch) -> None:
    monkeypatch.setenv("NETSEC_REPORT_NARRATIVE", "0")
    client = TestClient(create_app())
    eng_id = "eng-report-maturity-2"
    _seed_engagement(client, eng_id)

    missions = client.get("/missions").json()["missions"]
    host_mission = next(
        (
            item
            for item in missions
            if item["engagement_id"] == eng_id and item["mission_type"] == "host_pentest"
        ),
        None,
    )
    assert host_mission is not None, "prepared host run should expose a Host mission"
    live = client.get(f"/missions/{host_mission['mission_id']}/report?view=live")
    assert live.status_code == 200, live.text
    payload = live.json()
    sections = {section["section_id"]: section for section in payload["sections"]}
    assert "web_surface" in sections, list(sections)
    assert "vulnerability_findings" in sections, list(sections)
    assert any("www.example.test" in str(item) for item in sections["web_surface"]["items"])
    assert payload["metrics"].get("model_provider") or payload["metrics"].get("model")

def test_build_report_writer_workspace_context_projects_compact_facts() -> None:
    from netsec_control_plane.reporting import build_report_writer_workspace_context

    context = build_report_writer_workspace_context(
        "eng-report-maturity-ws",
        [
            {
                "event_type": "workspace.channel_updated",
                "payload": {
                    "channel_id": "candidate:sqli",
                    "status": "candidate",
                    "category": "sqli",
                    "validation_depth": "evidence_only",
                },
            },
            {
                "event_type": "agent_runtime.tool_loop_turn_recorded",
                "payload": {
                    "tool_result_envelopes": [
                        {
                            "envelope_id": "toolenv_1",
                            "tool_id": "curl_http_probe",
                            "summary": "HTTP/1.1 200 OK",
                            "result_preview": "Login page returned 200",
                            "command": ["curl", "-i", "http://t/login.php"],
                            "request_arguments": {"url": "http://t/login.php", "method": "GET"},
                        }
                    ],
                    "metadata": {
                        "evidence_judgements": [
                            {"evidence_id": "toolenv_1", "level": "l4_control", "status": "accepted"}
                        ]
                    },
                },
            },
        ],
    )
    assert context["channel_count"] == 1
    assert context["candidate_channel_count"] == 1
    assert context["evidence_count"] == 1
    assert context["evidence_judgement_count"] == 1
    assert context["unadjudicated_channels"][0]["channel_id"] == "candidate:sqli"
    assert context["evidence"][0]["judgement_status"] == "confirmed"
    assert context["completion_ready"] is False
    assert context["completion_blocker_count"] >= 1
    assert context["completion_advisory"]["phase"]
    assert context["completion_advisory"]["blockers"]


def test_report_writer_context_uses_latest_host_workboard() -> None:
    from netsec_control_plane.reporting import build_report_writer_workspace_context

    accepted_id = "obligation:sqli:rev-1"
    context = build_report_writer_workspace_context(
        "eng-report-writer-host",
        [
            {
                "event_type": "host.evidence.judged",
                "payload": {
                    "terminal_status": "finished",
                    "turn_index": 9,
                    "obligations": [
                        {
                            "id": accepted_id,
                            "status": "accepted",
                            "claim_class": "sqli",
                            "target": "http://target.test/item?id=1",
                            "evidence_refs": ["ev-readback"],
                        }
                    ],
                    "evidence_judgements": [
                        {
                            "claim_id": accepted_id,
                            "channel_id": accepted_id,
                            "status": "accepted",
                            "claim_kind": "hypothesis",
                            "class": "sqli",
                            "target": "http://target.test/item?id=1",
                            "evidence_shape": "readback",
                            "evidence_refs": ["ev-readback"],
                            "reason": "the backend row was read back",
                        }
                    ],
                    "model_usage": {"calls": 4},
                    "budget": {"tool_calls_used": 7},
                },
            }
        ],
    )

    assert context["phase"] != "recon"
    assert context["completion_ready"] is True
    assert context["coverage_readings"]["obligation_total"] == 1
    assert context["coverage_readings"]["obligation_open_count"] == 0
    assert context["coverage_readings"]["obligation_terminal_rate"] == 1.0
    assert context["coverage_readings"]["host_target_terminal_status"] == "finished"
    assert context["coverage_readings"]["host_target_model_call_count"] == 4
    assert context["coverage_readings"]["host_target_tool_call_count"] == 7
    assert context["evidence_judgement_count"] == 1
    assert context["judgement_summary"][0]["claim_id"] == accepted_id


def test_subagent_fanout_plan_endpoint_is_available_and_disabled_by_default() -> None:
    from netsec_control_plane import create_app

    client = TestClient(create_app())
    eng_id = "eng-report-fanout-plan"
    _seed_engagement(client, eng_id)
    response = client.post(f"/engagements/{eng_id}/subagent-fanout:plan")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["policy"]["min_channels"] >= 1
    assert payload["policy"]["max_groups"] >= 1
    assert payload["request_count"] == 0


def test_subagent_fanout_plan_endpoint_publishes_objective_categories() -> None:
    from netsec_control_plane import create_app

    client = TestClient(create_app())
    eng_id = "eng-report-fanout-objectives"
    created = client.post(
        "/engagements",
        json={
            "engagement_id": eng_id,
            "root_domains": ["example.test"],
            "risk_mode": "open_mode",
            "objectives": (
                "Prove SQL injection. Authentication is only a prerequisite. "
                "Do not test XSS, CSRF, or other unrelated classes."
            ),
        },
    )
    assert created.status_code == 200, created.text

    response = client.post(f"/engagements/{eng_id}/subagent-fanout:plan")

    assert response.status_code == 200, response.text
    assert response.json()["policy"]["allowed_categories"] == ["sqli"]
def test_same_channel_with_reworded_titles_is_one_finding() -> None:
    """A finding's identity is (category family, target, channel) -- not the
    model-authored title. One command-injection channel previously surfaced as
    seven findings because the model reworded the title once per proof."""

    from netsec_control_plane.reporting import _vulnerability_findings_section

    target = "http://dvwa/vulnerabilities/exec/"
    host_rows = tuple(
        {
            "status": "completed",
            "category": category,
            "target": target,
            "title": title,
            "proof_refs": (f"{stage}/x",),
        }
        for category, title, stage in (
            ("command_injection", "dvwa exec ip rce", "l3"),
            ("rce", "dvwa exec ip rce uid33 readback", "l5"),
            ("command_injection", "cmd:dvwa exec ip", "l4"),
        )
    )
    section = _vulnerability_findings_section((), host_rows)
    body = section.content if hasattr(section, "content") else str(section)
    # The channel collapses to a single row, and the deepest proof stage wins.
    assert body.count("exec/") >= 1
    assert "uid33 readback" in body
    assert "cmd:dvwa exec ip" not in body
def test_signal_confirmed_findings_are_not_labelled_as_host_verified() -> None:
    """Provenance must be explicit: a finding produced by the deterministic
    signal layer has no Host validation channel, so the default label used to
    claim "Host 验证" for something the Host never validated -- the two-level
    ambiguity between the Host report and the project report."""

    from netsec_control_plane.reporting import _host_finding_row

    signal_row = _host_finding_row(
        {
            "finding_id": "evidence_signal:weak_session",
            "title": "weak session",
            "category": "weak_session",
            "channel": "",
            "risk_level": "low",
        },
        "zh-CN",
    )
    # A readback row only reaches the confirmed projector when Evidence Judge
    # accepted its evidence, and the label says exactly that (a readback is not
    # an automatic verdict).
    assert signal_row["provenance"] == "readback_evidence_accepted"
    assert "证据判定接受" in signal_row["test_tool"]
    assert "Host 验证" not in signal_row["test_tool"]

    host_row = _host_finding_row(
        {
            "finding_id": "task-1",
            "title": "sqli",
            "category": "sqli",
            "channel": "l5_impact",
            "risk_level": "high",
        },
        "zh-CN",
    )
    assert host_row["provenance"] == "host_verified"
    assert "L5" in host_row["test_tool"]
def test_confirmed_finding_without_evidence_is_downgraded() -> None:
    """P5: no "confirmed" finding without a target-bound evidence ref.

    The recorded run projected 6 channels to ``confirmed_without_evidence_ref``
    and 7 to ``refuted_without_evidence_ref``; the report must state a verdict
    the evidence supports instead of repeating the model's claim.
    """

    from netsec_control_plane.reporting import (
        _host_finding_row,
        _host_finding_verification,
    )

    claimed = {
        "finding_id": "finding_xss_1",
        "title": "Stored XSS",
        "category": "stored_xss",
        "status": "completed",
        "target": "http://target.test/guestbook",
        "proof_refs": ["l5/impact-1"],
        "evidence_refs": [],
    }
    verified, reason = _host_finding_verification(claimed)
    assert (verified, reason) == (False, "confirmed_without_evidence_ref")
    row = _host_finding_row(claimed, "zh-CN")
    assert row["verified"] is False
    assert row["status"] == "candidate"
    assert row["downgrade_reason"] == "confirmed_without_evidence_ref"
    assert "降级" in row["downgrade_reason_label"]

    shallow = {
        **claimed,
        "evidence_refs": ["ev_tool_1"],
        "proof_refs": ["l3/candidate-1"],
        "param": "message",
        "method": "POST",
    }
    verified, reason = _host_finding_verification(shallow)
    assert (verified, reason) == (False, "evidence_level_below_confirmation")

    backed = {
        **claimed,
        "evidence_refs": ["ev_tool_1"],
        "proof_refs": ["l5/impact-1"],
        "param": "message",
        "method": "POST",
    }
    verified, reason = _host_finding_verification(backed)
    assert (verified, reason) == (True, "")
    assert _host_finding_row(backed, "zh-CN")["verified"] is True


def test_the_report_never_publishes_an_internal_identifier_as_prose() -> None:
    """r21's report read "ev tool 9674484c25f5d8d4423c3d80", "asset url 14a7685ad64a9cf7091f".

    Two paths produced that: ``_ref_human_label`` (underscores -> spaces) and the
    markdown title fallback that used ``finding_id`` last.  A reader learns
    nothing from an id, and it makes a real finding look like debug output.
    """

    from netsec_control_plane.reporting import (
        _looks_like_internal_ref,
        _ref_human_label,
        _zh_category_label,
    )

    assert _ref_human_label("ev_tool_9674484c25f5d8d4423c3d80") == ""
    assert _ref_human_label("evidence://ev_tool_08897406ce7df67a334769b7") == ""
    assert _looks_like_internal_ref("asset url 14a7685ad64a9cf7091f") is True
    assert _looks_like_internal_ref("mission 3bca451ff4bc9aa1626b74bf") is True
    # A readable ref still becomes a label.
    assert _ref_human_label("l4_control:curl-exec-readback") == "curl exec readback"
    # Aliases reach the report as labels, not raw tokens.
    assert _zh_category_label("upload") == "文件上传"
    assert _zh_category_label("lfi") == "文件包含/路径穿越"
    assert _zh_category_label("readme-md") == "未分类"


def test_report_metrics_accept_every_type_the_producer_writes() -> None:
    """r19 (2026-09-16): a *non-zero ratio* broke report serving completely.

    ``EngagementReportResponse.metrics`` was typed ``dict[str, int | bool | str]``.
    Ratios are floats, so every ratio that happened to be 0 (an int) validated
    and the first non-zero one -- ``model_authored_unit_ratio = 0.0652`` -- made
    the response model raise three union errors.  ``host_report_recovery`` then
    failed on every pass and retried instead of delivering a report (5 failed
    passes, ~4 minutes of wasted model calls).
    """

    from datetime import datetime, timezone

    from netsec_control_plane.reporting import EngagementReportResponse

    report = EngagementReportResponse(
        engagement_id="eng-metrics-types",
        report_id="rpt_metrics_types",
        document_id="doc_metrics_types",
        generated_at=datetime.now(timezone.utc),
        title="Metrics types",
        executive_summary="summary",
        safety_boundary=("scope is limited to the authorized target",),
        source_sha256="deadbeef",
        markdown_sha256="",
        # Every shape the reporting layer actually writes.
        metrics={
            "model_authored_unit_ratio": 0.0652,
            "narrowed_with_reason_ratio": 1.0,
            "finding_confirmation_ratio": 0.0,
            "cache_hit_rate": 0.928,
            "zero_model_units_run": False,
            "endpoint_unprobed_count": 0,
            "highest_risk_level": "high",
        },
        sections=(),
        markdown="",
    )
    assert report.metrics["model_authored_unit_ratio"] == 0.0652


def test_report_metrics_type_list_keeps_float() -> None:
    """Non-vacuity: dropping ``float`` from the union must fail this test."""

    from netsec_control_plane.reporting import EngagementReportResponse

    annotation = EngagementReportResponse.model_fields["metrics"].annotation
    value_type = getattr(annotation, "__args__", ())[-1]
    assert float in getattr(value_type, "__args__", ()), annotation


def test_the_remediation_section_publishes_facts_not_advice() -> None:
    """The remediation section publishes facts, not advice.

    Measured 2026-09-21: `_finding_remediation` matched words in a finding's own title to pick one
    of nine English remediation sentences, the five surface-signal items carried five more, and
    the console kept a second table translating those sentences back into Chinese.  Two
    implementations of one deliverable, both decided by keywords -- while the report prompt asks
    the *model* for the remediation.  The section now names which items are open; the advice comes
    from the model (or stays a named gap).
    """

    from netsec_v2_contracts import CandidateFinding

    from netsec_control_plane.reporting import WebAssessmentRecord, _remediation_section

    assessment = WebAssessmentRecord(
        engagement_id="eng-1",
        candidate_findings=(
            CandidateFinding(
                finding_id="finding-1",
                title="SQL injection at the login form",
                category="sqli",
                severity_signal="high",
            ),
        ),
    )
    section = _remediation_section(assessment, {})
    finding_items = [item for item in section.items if item.get("driver") == "sqli"]

    assert finding_items, "the open finding must be listed"
    assert not finding_items[0].get("recommendation"), (
        "the platform must not write the remediation: the report prompt asks the model for it, and "
        "a keyword table deciding it is the defect this replaced"
    )
    assert all(
        "Triage the candidate with its evidence refs" not in str(item.get("recommendation") or "")
        for item in section.items
    )


def test_the_summary_fact_pack_names_the_risk_level_in_the_reports_language() -> None:

    """A raw enum token in the fact pack is how a finished report said "最高风险为 none。".

    The report writer reads this line and is told not to invent wording; handing it the
    platform's own token leaves it nothing to translate with.  The Chinese fact pack names
    the level in Chinese ("无" when nothing was confirmed).
    """

    from netsec_control_plane.reporting import ReportSection, _markdown_section

    section = ReportSection(
        section_id="summary",
        title="测试结论",
        summary="",
        items=[
            {
                "confirmed_finding_count": 0,
                "candidate_finding_count": 2,
                "highest_risk_level": "none",
                "stage1_asm_completed": True,
                "stage2_host_started": False,
            }
        ],
    )
    text = "\n".join(_markdown_section(section, response_language="zh-CN"))
    assert "最高风险等级：无" in text
    assert "none" not in text

    stated = section.model_copy(
        update={"items": [{**section.items[0], "highest_risk_level": "high"}]}
    )
    stated_text = "\n".join(_markdown_section(stated, response_language="zh-CN"))
    assert "最高风险等级：高" in stated_text
    assert "high" not in stated_text


def test_report_metrics_type_list_keeps_float_marker() -> None:
    """Kept separate so the type check above stays the one it was."""

    from netsec_control_plane.reporting import EngagementReportResponse

    annotation = EngagementReportResponse.model_fields["metrics"].annotation
    value_type = getattr(annotation, "__args__", ())[-1]
    assert float in getattr(value_type, "__args__", ()), annotation


def test_report_header_states_the_deduped_category_count() -> None:
    """P5: the header must state the category count *after* dedup."""

    from datetime import datetime, timezone

    from netsec_control_plane.reporting import (
        EngagementReportResponse,
        ReportSection,
        _markdown_report,
    )

    report = EngagementReportResponse(
        engagement_id="eng-report-header",
        report_id="rpt_header_1",
        document_id="doc_header_1",
        generated_at=datetime.now(timezone.utc),
        title="Header check",
        executive_summary="summary",
        safety_boundary=("scope is limited to the authorized target",),
        source_sha256="deadbeef",
        markdown_sha256="",
        metrics={
            "deduped_category_count": 3,
            "verified_finding_count": 2,
            "downgraded_finding_count": 1,
        },
        sections=(
            ReportSection(
                section_id="vulnerability_findings",
                title="Vulnerability findings",
                summary="3 findings across 3 distinct categories",
                items=(),
            ),
        ),
        markdown="",
    )
    markdown = _markdown_report(report)
    assert "Distinct categories after dedup" in markdown
    assert "`3`" in markdown
    assert "Findings downgraded for insufficient evidence" in markdown
    assert "`1`" in markdown


def test_finding_level_counts_are_derived_from_the_rows() -> None:
    """Regression for the r6 report: header 43, metrics 45, rows 8.

    One report said three different numbers for "how many findings were
    confirmed": the header came from the channel-level host-validation rows, the
    metrics candidate count from the assessment, and the deduplicated section
    rows carried 8 `status=confirmed`.  The finding-level counts are derived from
    the rows only, and a row with neither a status nor evidence is an
    observation, not a finding.
    """

    from netsec_control_plane.reporting import ReportSection, _finding_level_counts

    section = ReportSection(
        section_id="vulnerability_findings",
        title="Findings",
        summary="",
        items=(
            {"title": "SQLi", "category": "sqli", "status": "confirmed", "verified": True, "evidence_ids": ["e1"]},
            {"title": "XSS", "category": "xss", "status": "candidate", "verified": False, "evidence_ids": ["e2"]},
            {"title": "XSS stored", "category": "xss", "status": "candidate", "verified": False, "evidence_ids": ["e3"]},
            {
                "title": "LFI",
                "category": "lfi",
                "verified": False,
                "evidence_ids": ["e4"],
                "downgrade_reason": "evidence_level_below_confirmation",
            },
            {"title": "DVWA module present behind auth gate", "category": "recon"},
        ),
    )
    counts = _finding_level_counts(section)
    assert counts["confirmed_finding_count"] == 1
    assert counts["candidate_finding_count"] == 2
    assert counts["observation_row_count"] == 1
    assert counts["deduped_category_count"] == 4
    assert counts["downgraded_finding_count"] == 1
    assert counts["verified_finding_count"] == 1
    # No section at all is a valid report state: zeros, never an exception.
    assert _finding_level_counts(None)["confirmed_finding_count"] == 0

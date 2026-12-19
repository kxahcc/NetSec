"""One evidence number space, published with the report (C.71b / C.70b follow-up).

Three readers used to number evidence independently: the dossier handed to the report
writer, the web evidence browser (both from ``collect_evidence_refs``), and the renderer
(``reporting._evidence_numbering``: the findings section's citation order).  Only the first
two agreed, so the same document could say "Evidence 3" in the prose the writer wrote and
mean a different entry in its own index -- measured 2026-09-19 on r22, where the report's
"Evidence 1..4" were web-explorer entries 24 / 17 / (absent) / 18.

The second half of this file pins the other defect that fix exposed: the token pattern
``evidence_[a-z0-9_]+`` also matches the platform's *vocabulary* -- ``evidence_ref_count``,
``evidence_judge``, ``evidence_synced`` -- so the audit report renamed its own column
headers to "Evidence 1" and published a three-row index of nothing.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane import reporting  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402
from netsec_control_plane.app import create_app  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AgentEvent,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    TargetBinding,
)

REAL_ID = "ev_tool_3030b5b5d5aead57b4553999"
ASSESSMENT_ID = (
    "evidence_web_surface_bd2a3a17f3764badb8bfab0533a2ce45"
    "_asset_url_14a7685ad64a9cf7091f_httpx_a6b8b0d008b9"
)


def _report(*, number_map: dict[str, int], sections: tuple = ()) -> SimpleNamespace:
    return SimpleNamespace(
        evidence_number_map=number_map,
        response_language="en-US",
        sections=sections,
    )


def test_the_platforms_own_words_are_not_evidence_ids() -> None:
    text = "| sync_id | evidence_ref_count | host_run.evidence_synced | evidence_judge |"

    assert reporting._EVIDENCE_TOKEN_RE.findall(text) == []


def test_real_evidence_ids_are_still_recognised() -> None:
    assert reporting._EVIDENCE_TOKEN_RE.findall(f"see {REAL_ID}") == [REAL_ID]
    assert reporting._EVIDENCE_TOKEN_RE.findall(f"see {ASSESSMENT_ID}") == [ASSESSMENT_ID]


def test_an_audit_table_keeps_its_column_names() -> None:
    """The regression: these became ``Evidence 1..3`` and produced a fake index."""

    lines = [
        "| sync_id | evidence_ref_count | checkpoint_count |",
        "| --- | --- | --- |",
        "| evt_bf10 | host_run.evidence_synced | 2 |",
    ]
    report = _report(number_map={})

    rendered = "\n".join(reporting._with_evidence_index(list(lines), report))

    assert "evidence_ref_count" in rendered
    assert "host_run.evidence_synced" in rendered
    assert "Evidence 1" not in rendered
    assert "Evidence index" not in rendered


def test_the_document_uses_the_number_the_browser_and_the_writer_use() -> None:
    """A citation is numbered by the published map, not by where it appears in the text."""

    lines = ["A finding cites the request that proved it.", "", f"Raw id: {REAL_ID}"]
    report = _report(number_map={REAL_ID: 17})

    rendered = "\n".join(reporting._with_evidence_index(list(lines), report))

    assert "Evidence 17" in rendered
    assert f"`{REAL_ID}`" in rendered, "the platform identifier lives in the index"
    assert rendered.count("Evidence 17") == 2, rendered


def test_a_finding_is_numbered_from_the_published_map_too() -> None:
    """The findings block and the index must agree -- that was the original split."""

    section = reporting.ReportSection(
        section_id="vulnerability_findings",
        title="Confirmed findings",
        summary="",
        items=({"title": "SQL injection", "status": "confirmed", "evidence_ids": [REAL_ID]},),
    )
    lines = reporting._markdown_section(section, evidence_number_map={REAL_ID: 17})
    rendered = "\n".join(reporting._with_evidence_index(lines, _report(number_map={REAL_ID: 17})))

    assert "Evidence 17" in rendered
    # Not "Evidence 1" -- and not "Evidence 1" hiding inside "Evidence 17" either.
    assert re.search(r"Evidence 1(?!\d)", rendered) is None, rendered


def _evidence(evidence_id: str) -> EvidenceReference:
    return EvidenceReference(
        evidence_id=evidence_id,
        stage=EvidenceStage.HOST_PENTEST,
        evidence_type=EvidenceType.RAW_OUTPUT,
        artifact_uri=f"runtime/evidence/{evidence_id}.txt",
        target_binding=TargetBinding(url="http://dvwa.local/"),
    )


def _store_with_evidence() -> tuple[InMemoryControlPlaneStore, str]:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-numbering", root_domains=("dvwa.local",))
    )
    for evidence in (_evidence(REAL_ID), _evidence("ev_tool_7e80bf40ebe8f6771029d476")):
        store.append_event(
            engagement.engagement_id,
            event_type="host_run.evidence_progress",
            actor="operator",
            payload={"note": "probe finished"},
            evidence_refs=(evidence,),
        )
    return store, engagement.engagement_id


def test_the_map_is_the_list_the_evidence_browser_serves() -> None:
    """Same collector, so a number in a document resolves in the browser."""

    store, engagement_id = _store_with_evidence()
    client = TestClient(create_app(store=store))

    served = client.get(f"/engagements/{engagement_id}/evidence").json()["evidence_refs"]
    browser = {str(ref["evidence_id"]): index + 1 for index, ref in enumerate(served)}

    assert reporting.evidence_number_map_for(
        host_events=tuple(store.list_events(engagement_id))
    ) == browser
    assert browser, "the fixture must record evidence, or this test proves nothing"


def test_a_mission_view_must_be_handed_the_engagement_map() -> None:
    """A subset of the events numbers differently -- which is why the caller passes one in."""

    store, engagement_id = _store_with_evidence()
    events = tuple(store.list_events(engagement_id))
    whole = reporting.evidence_number_map_for(host_events=events)
    subset = reporting.evidence_number_map_for(host_events=events[:1])

    assert whole != subset, "the fixture must have two pieces of evidence to tell these apart"
    assert set(subset) < set(whole), (subset, whole)

    # What the caller hands in is what the report publishes and renders from.
    class _Flow:
        def model_dump(self, mode: str = "json") -> dict:
            return {}

    common = {
        "assets": (),
        "assessment": None,
        "host_runs": (),
        "flow_state": _Flow(),
        "response_language": "en-US",
    }
    engagement = store.get_engagement(engagement_id)

    local = reporting.build_engagement_report(
        engagement=engagement, events=events[:1], **common
    )
    handed = reporting.build_engagement_report(
        engagement=engagement, events=events[:1], evidence_number_map=whole, **common
    )

    assert local.evidence_number_map == subset
    assert handed.evidence_number_map == whole


def test_a_citation_the_platform_does_not_know_is_not_vouched_for() -> None:
    """The index lists evidence; an id the map does not know is not evidence.

    Such a token used to be given a fresh number and published as an index row, so the index
    vouched for a citation nobody can resolve (measured 2026-09-19: every results report cited
    ``…_nuclei``, an id the nuclei parser invented until ``3fee2d48``).

    The body half followed: a 90-character platform id the platform itself cannot resolve is an
    internal term in a user-facing document, so it renders as a *named gap*.  The gap has to be
    visible -- dropping the citation silently would hide a row that cited something.
    """

    unresolved = "evidence_web_surface_aaaa1111bbbb2222cccc3333_asset_url_1_nuclei"
    lines = ["A row cites an id nobody recorded.", "", f"Raw: {unresolved}"]
    report = _report(number_map={REAL_ID: 17})

    rendered = "\n".join(reporting._with_evidence_index(list(lines), report))

    body, _, index = rendered.partition("## Evidence index")
    assert unresolved not in body, "a platform id the reader cannot open is not a phrase to print"
    assert "evidence not found" in body, "the gap has to be named, not dropped"
    assert unresolved not in index, "the index must not vouch for it"
    assert "Evidence 18" not in rendered, rendered


def test_evidence_index_only_lists_ids_the_body_actually_cites() -> None:
    cited = "evidence_web_surface_run1_httpx_aabbccddeeff0011"
    unused = "ev_tool_aabbccddeeff0011"
    lines = ["The confirmed response is bound here.", "", f"Raw: {cited}"]
    report = _report(number_map={cited: 7, unused: 8})

    rendered = "\n".join(reporting._with_evidence_index(lines, report))

    assert "Evidence 7" in rendered
    assert cited in rendered
    assert unused not in rendered
    assert "Evidence 8" not in rendered


def test_a_report_builds_when_the_flow_carries_no_metrics() -> None:
    """``channel_level_*`` defaults to the counts, never to ``None``.

    The line used to read ``candidate_finding_count`` *before* the block below wrote it, so a
    report built without flow metrics carried ``channel_level_candidate_count = None`` and the
    response model -- ``dict[str, int | float | bool | str]`` -- rejected the whole document.
    """

    store, engagement_id = _store_with_evidence()
    events = tuple(store.list_events(engagement_id))

    class _Flow:
        def model_dump(self, mode: str = "json") -> dict:
            return {}

    report = reporting.build_engagement_report(
        engagement=store.get_engagement(engagement_id),
        assets=(),
        assessment=None,
        host_runs=(),
        events=events,
        flow_state=_Flow(),
        response_language="en-US",
    )

    assert report.metrics["channel_level_candidate_count"] == report.metrics[
        "candidate_finding_count"
    ]
    assert isinstance(report.metrics["channel_level_candidate_count"], int)


def test_legacy_host_events_still_use_canonical_findings_without_snapshot(
    monkeypatch,
) -> None:
    def _forbidden(*_args, **_kwargs):
        raise AssertionError("canonical Host report recalculated a legacy projection")

    monkeypatch.setattr(
        reporting,
        "ledger_for_events_cached",
        _forbidden,
    )
    class _Flow:
        def model_dump(self, mode: str = "json") -> dict:
            return {}

    store, engagement_id = _store_with_evidence()
    finding = {
        "finding_id": "finding-canonical",
        "hypothesis_id": "hyp-canonical",
        "claim_class": "sqli",
        "target": "http://target.test/item",
        "method": "GET",
        "parameter": "id",
        "title": "SQL injection",
        "description": "The id parameter reaches SQL.",
        "risk_level": "high",
        "impact": "Database data is readable.",
        "poc": "GET /item?id=1%27",
        "remediation": "Use parameterized queries.",
        "evidence_refs": [REAL_ID],
    }
    event = AgentEvent(
        event_id="evt-legacy-canonical-host",
        engagement_id=engagement_id,
        event_type="host.session.finished",
        actor="test",
        run_id="host-legacy",
        payload={
            "host_run_id": "host-legacy",
            "terminal_status": "completed",
            "obligations": {
                "obligation-canonical": {
                    "id": "obligation-canonical",
                    "status": "accepted",
                    "claim_kind": "finding",
                    "claim_class": "sqli",
                }
            },
            "domain_ledger": {
                "finding_count": 1,
                "coverage_debt_count": 0,
                "finding_contract_debt_count": 0,
                "accepted_verdict_without_finding_count": 0,
                "finding_without_accepted_verdict_count": 0,
            },
            "domain_findings": [finding],
        },
    )

    report = reporting.build_engagement_report(
        engagement=store.get_engagement(engagement_id),
        assets=(),
        assessment=None,
        host_runs=(),
        events=(event,),
        coverage_events=(event,),
        flow_state=_Flow(),
        response_language="en-US",
    )

    assert report.metrics["confirmed_finding_count"] == 1
    assert report.metrics["domain_finding_count"] == 1
    assert report.metrics["host_validation_finding_count"] == 1
    assert report.metrics["domain_ledger_finding_agreement"] == 1


def test_mission_report_can_read_coverage_from_the_engagement_scope() -> None:
    class _Flow:
        def model_dump(self, mode: str = "json") -> dict:
            return {}

    store, engagement_id = _store_with_evidence()
    coverage_event = AgentEvent(
        event_id="evt-host-coverage",
        engagement_id=engagement_id,
        event_type="host.tool_batch.completed",
        actor="test",
        run_id="host-1",
        payload={
            "host_run_id": "host-1",
            "recent_results": [
                {
                    "call_id": "call-1",
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "request_arguments": {
                        "url": "http://target.test/item?id=1"
                    },
                }
            ],
        },
    )

    report = reporting.build_engagement_report(
        engagement=store.get_engagement(engagement_id),
        assets=(),
        assessment=None,
        host_runs=(),
        events=(),
        coverage_events=(coverage_event,),
        flow_state=_Flow(),
        response_language="en-US",
    )

    assert report.metrics["endpoint_discovered_count"] == 1
    assert report.metrics["endpoint_probed_count"] == 1
    assert report.metrics["input_tested_count"] == 1


def test_canonical_report_counts_inputs_exercised_by_hypotheses() -> None:
    input_row = {
        "kind": "input",
        "target": "http://target.test/item",
        "method": "GET",
        "location": "query",
        "name": "id",
        "review_status": "",
    }
    snapshot = {
        "counts": {"input_point_count": 1},
        "surface_facts": [input_row],
        "mechanism_hypotheses": [
            {
                "target": input_row["target"],
                "method": "GET",
                "parameter": "id",
                "claim_class": "sqli",
                "status": "accepted",
                "evidence_refs": ["ev-tested"],
            }
        ],
        "verdicts": [],
    }

    input_coverage, *_ = reporting._canonical_report_coverage(snapshot, {})

    assert input_coverage["discovered_count"] == 1
    assert input_coverage["tested_count"] == 1
    assert input_coverage["untested_count"] == 0


def test_executive_summary_separates_unvisited_from_unreviewed_surfaces() -> None:
    summary = reporting._executive_summary(
        assets=(),
        assessment=None,
        host_runs=(),
        host_evidence_syncs=(),
        agent_actions=(),
        flow={},
        response_language="en-US",
        coverage={
            "endpoint_unvisited_count": 3,
            "endpoint_unresolved_count": 32,
            "class_coverage_class_count": 7,
            "class_coverage_without_any_claim": 0,
        },
    )

    assert "3 discovered endpoint(s) remain unvisited" in summary
    assert "32 endpoint(s) still lack an evidence-backed surface review" in summary
    assert "were neither requested" not in summary

"""Regressions found by the r10 acceptance run (all fixed at the root)."""

from __future__ import annotations

from types import SimpleNamespace

from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig
from netsec_control_plane.app_helpers import _evidence_lifecycle_counts
from netsec_control_plane.reporting import _host_finding_row, _vulnerability_findings_section


def test_a_host_finding_nobody_rated_says_it_is_unrated() -> None:
    """r10's symptom was fixed by a class baseline; I6.1 (2026-09-18) removes it.

    The r10 fix made a silent model read as ``high`` for SQLi by filling in a
    per-class rating -- which is the platform rating the finding.  The rating is the
    model's to state, the judge contract re-asks it inside the run when it did not
    (F109), and the report publishes the absence honestly.
    """
    row = {
        "finding_id": "evidence_signal:l4:x",
        "title": "SQLi confirmed",
        "category": "sqli",
        "channel": "l4_control",
        "status": "completed",
        "summary": "boolean-based SQL injection confirmed with a bound request",
        "target": "http://dvwa.local/vulnerabilities/sqli/",
    }

    rendered = _host_finding_row(row, "en-US")
    assert rendered["risk_level"] == "unstated"
    assert rendered["risk_basis"] == "severity_unstated"
    # A stated signal still wins, unchanged by this decision.
    rated = _host_finding_row({**row, "risk_level": "high"}, "en-US")
    assert rated["risk_level"] == "high"
    assert rated["risk_basis"] == "severity_signal"


def test_findings_section_summary_excludes_observation_rows() -> None:
    findings = (
        SimpleNamespace(
            finding_id="f1",
            title="SQL injection",
            category="sqli",
            url="http://t/a",
            param="id",
            method="GET",
            severity_signal="high",
            # A row with evidence is a finding; a row without would be a mapping
            # observation and correctly belong to the other module.
            evidence_refs=(SimpleNamespace(evidence_id="ev_tool_1", artifact_uri=""),),
            validation_plan={},
        ),
    )
    section = _vulnerability_findings_section(findings, ())
    # A one-row findings list must say "1 finding", never a count that includes
    # rows the observations module owns.
    assert "1 finding(s)" in section.summary
    assert len(section.items) == 1


def test_evidence_lifecycle_counts_accepts_unlevelled_judgements() -> None:
    events = (
        SimpleNamespace(
            payload={
                "evidence_judgements": [
                    {
                        "ref": "ev_tool_1",
                        "information_source": "observation",
                        "status": "accepted",
                        "claim": "probe returned the marker",
                    },
                    {
                        "ref": "ev_tool_2",
                        "information_source": "observation",
                        "status": "accepted",
                        "level": "l4_control",
                    },
                    {"ref": "ev_tool_3", "information_source": "observation", "status": "needs_evidence"},
                    {"ref": "ev_tool_4", "information_source": "knowledge", "status": "accepted"},
                ]
            },
        ),
    )
    counts = _evidence_lifecycle_counts(events, ("ev_tool_1", "ev_tool_2"))
    assert counts["judged"] == 4
    assert counts["accepted"] == 2
    assert counts["accepted_leveled"] == 1


def test_evidence_lifecycle_counts_accepts_the_production_judgement_shape() -> None:
    """r11 shape: ``evidence_ref`` + ``level`` and **no** ``information_source``.

    Reading only ref/evidence_id/finding_id, and requiring an explicit
    ``information_source``, made the accepted-evidence metric read 0 while SQLi /
    cmd-injection / LFI / XSS proofs were accepted.
    """

    events = (
        SimpleNamespace(
            payload={
                "evidence_judgements": [
                    {
                        "level": "l3_candidate",
                        "status": "accepted",
                        "finding_id": "candidate:dvwa-sqli-id",
                        "evidence_ref": "ev_tool_sqli",
                    },
                    {
                        "level": "l3_candidate",
                        "status": "accepted",
                        "finding_id": "candidate:dvwa-cmdi-ip",
                        "evidence_ref": "ev_tool_cmdi",
                    },
                    {
                        "level": "l3_candidate",
                        "status": "needs_evidence",
                        "finding_id": "candidate:dvwa-x",
                        "evidence_ref": "ev_tool_x",
                    },
                ]
            },
        ),
    )
    counts = _evidence_lifecycle_counts(events, ())
    assert counts["accepted"] == 2
    assert counts["accepted_leveled"] == 2


class _Client:
    def __init__(self, *, autonomous: bool = True) -> None:
        self.posts: list[tuple[str, dict]] = []
        self.autonomous = autonomous

    def post_json(self, path: str, payload: dict) -> dict:
        self.posts.append((path, payload))
        return {"task": {"task_id": "retry-1"}, "event": {}, "snapshot": {}}

    def get_json(self, path: str) -> dict:
        raise AssertionError(path)


def _blocked_task() -> dict:
    return {
        "task_id": "operator.web_asset_intelligence.safe_validation.xss-validator",
        "status": "blocked",
        "attempt": 1,
        "blockers": [
            "{'action': 're_dispatch_channel_validation', 'requires': 'tool_execution_enabled'}"
        ],
        "metadata": {"source": "agent_spawn", "spawn_reason": "coverage_fanout"},
    }


def test_blocked_task_is_retried_in_autonomous_mode(monkeypatch) -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    monkeypatch.setattr(daemon, "_engagement_is_autonomous_mode", lambda client, engagement_id: True)
    client = _Client()
    daemon._auto_retry_repairable_tasks(client, engagement_id="eng-1", tasks=(_blocked_task(),))
    assert [path for path, _ in client.posts] == [
        "/engagements/eng-1/agent-runtime/tasks/operator.web_asset_intelligence.safe_validation.xss-validator:retry"
    ]


def test_blocked_task_is_left_alone_in_gated_mode(monkeypatch) -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    monkeypatch.setattr(daemon, "_engagement_is_autonomous_mode", lambda client, engagement_id: False)
    client = _Client()
    daemon._auto_retry_repairable_tasks(client, engagement_id="eng-1", tasks=(_blocked_task(),))
    assert client.posts == []

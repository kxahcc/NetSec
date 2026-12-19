# -*- coding: utf-8 -*-
"""Regression tests for evidence-derived learning (write/read/review)."""

import pytest

from netsec_control_plane import evidence_learning as el


class _Tech:
    def __init__(self, name):
        self.technologies = [name]


class _Svc:
    def __init__(self, technologies):
        self.technologies = technologies


class _Handoff:
    def __init__(self, technologies):
        self.service_findings = [_Svc(technologies)]


class _Run:
    def __init__(self, technologies=("Apache/2.4.25 (Debian)", "PHP")):
        self.handoff = _Handoff(technologies)


@pytest.fixture()
def tmp_store(tmp_path, monkeypatch):
    monkeypatch.setattr(el, "EVIDENCE_LEARNED_PATH", tmp_path / "evidence-learned.json")
    yield tmp_path


def _finding(category, cwe, title, poc, repro=""):
    return {
        "status": "completed",
        "category": category,
        "cwe": cwe,
        "title": title,
        "poc": poc,
        "repro": repro,
        "evidence_refs": ["ev_1"],
    }


def test_the_model_names_the_payload_and_the_platform_only_checks_it():
    """I6.5: the extractor is the model reading the proof, not a per-class table.

    The counter-example the ledger names: a real SQL injection sent as ``user=`` was
    invisible to the old per-class extraction (SQLi looked for ``id=``), so nothing was
    learned from a proof that plainly carried a payload.
    """

    finding = _finding(
        "sqli",
        "CWE-89",
        "SQL injection in user",
        "curl -s 'http://x/?user=1%27%20AND%20%271%27=%271'",
    )
    seen: list[dict] = []

    def extractor(packet):
        seen.append(dict(packet))
        return [
            {
                "value": "1' AND '1'='1",
                "parameter": "user",
                "evidence_ref": "ev_1",
                "why": "the boolean pair flipped the row set",
            }
        ]

    rows, reasons = el.extract_payload_declarations(finding, extractor=extractor)
    assert reasons == []
    assert rows and rows[0]["parameter"] == "user"
    assert rows[0]["value"] == "1' AND '1'='1"
    # The model was handed the recorded proof text, not a list of parameter names.
    assert "user=" in seen[0]["poc"]


def test_a_declaration_the_proof_does_not_support_is_named_not_stored():
    finding = _finding("sqli", "CWE-89", "SQL injection", "curl -s 'http://x/?user=1'")
    rows, reasons = el.extract_payload_declarations(
        finding,
        extractor=lambda _packet: [
            {"value": "union select 1,2", "parameter": "user", "evidence_ref": "", "why": ""}
        ],
    )
    assert rows == []
    assert "payload_declaration_value_not_in_recorded_proof" in reasons


def test_no_extractor_is_a_named_gap_not_a_silent_zero():
    finding = _finding("sqli", "CWE-89", "SQL injection", "curl -s 'http://x/?user=1'")
    rows, reasons = el.extract_payload_declarations(finding, extractor=None)
    assert rows == []
    assert reasons == ["payload_extraction_gap:no_model"]


def test_a_proof_with_no_payload_is_an_answer_not_a_gap():
    finding = _finding("info_disclosure", "CWE-200", "config backup", "curl -s http://x/config.bak")
    rows, reasons = el.extract_payload_declarations(finding, extractor=lambda _packet: [])
    assert rows == []
    assert reasons == ["payload_extraction_gap:model_declared_no_payload"]


def test_distill_writes_pattern_and_payload_candidates(tmp_store, monkeypatch):
    import netsec_control_plane.payload_generator as pg
    learned_path = tmp_store / "payload-learned.json"
    monkeypatch.setattr(pg, "_learned_payload_path", lambda: learned_path)
    run = _Run()
    findings = [
        _finding("sqli", "CWE-89", "SQL 注入（布尔差异）", "curl http://x/?id=1' AND '1'='1 -- -", "id=1 vs id=1' AND '1'='2"),
        _finding("command_injection", "CWE-78", "命令注入", "curl -d ip=127.0.0.1;id http://x/exec/", "uid=33"),
    ]
    declared = {
        "curl http://x/?id=1' AND '1'='1 -- -": [
            {"value": "1' AND '1'='1 -- -", "parameter": "id", "evidence_ref": "ev_1", "why": "boolean pair"}
        ],
        "curl -d ip=127.0.0.1;id http://x/exec/": [
            {"value": "127.0.0.1;id", "parameter": "ip", "evidence_ref": "ev_1", "why": "command ran"}
        ],
    }

    def extractor(packet):
        return declared.get(packet["poc"], [])

    outcome = el.distill_evidence_learned(
        engagement_id="eng_test", host_run=run, findings=findings, payload_extractor=extractor
    )
    assert outcome.added >= 2
    assert outcome.payloads_declared == 2
    assert outcome.payloads_unverifiable == 0
    entries = el._read_evidence_learned()
    assert any(e["component"] == "apache" and e["category"] == "sqli" for e in entries)
    assert all(e["status"] == "candidate" for e in entries)
    assert not any(e["component"] in {"debian", "dvwa", "dvwa 1.10"} for e in entries)
    # payload-learned candidates written through auto_learn_payload_candidates
    assert learned_path.is_file()
    import json as _json

    learned = _json.loads(learned_path.read_text(encoding="utf-8"))
    assert isinstance(learned, list) and learned, "the declaration must reach the learned store"
    assert all(row.get("parameter") for row in learned)
    assert all(row.get("evidence_ref") for row in learned)


def test_a_distillation_without_a_model_says_which_gap_it_hit(tmp_store, monkeypatch):
    """A silent zero would look like "there was nothing to learn" (I6.5)."""

    import netsec_control_plane.payload_generator as pg
    monkeypatch.setattr(pg, "_learned_payload_path", lambda: tmp_store / "payload-learned.json")
    findings = [_finding("sqli", "CWE-89", "SQL 注入", "curl http://x/?user=1' AND '1'='1")]
    outcome = el.distill_evidence_learned(
        engagement_id="eng_gap", host_run=_Run(), findings=findings
    )
    assert outcome.payloads_declared == 0
    assert outcome.gap_reasons == ("payload_extraction_gap:no_model",)


def test_a_zero_distillation_says_why(tmp_store, monkeypatch):
    """F52: both live runs recorded ``added_entries: 0`` and nothing else."""

    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

    from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore
    from netsec_control_plane.app_helpers import _distill_evidence_learned_pass

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-learn", root_domains=("example.test",))
    )
    host_run = _Run()
    host_run.run_id = "run-learn"
    host_run.mission_id = ""
    host_run.conversation_id = ""
    host_run.graph_run_id = ""
    added, event = _distill_evidence_learned_pass(
        store=store,
        engagement_id="eng-learn",
        host_run=host_run,
        events=(),
    )
    assert added == 0
    assert event is not None
    payload = event.payload
    # The zero is explained, and the facts behind it are on the record.
    assert payload["confirmed_finding_count"] == 0
    assert "nothing to distil" in payload["reason"]
    # I6.5: the payload half reports its own numbers, so a payload zero can never hide
    # behind the pattern zero.
    assert payload["payloads_declared_from_model"] == 0
    assert payload["payloads_unverifiable"] == 0
    assert payload["payload_extraction_gaps"] == []


def test_the_zero_distillation_names_the_scope_it_read(tmp_store, monkeypatch):
    """F83 (r22 2026-09-17): the message said "no confirmed finding in this run"
    while the function only ever read this Host run's validation rows -- and the
    run's report later published confirmed findings from the engagement-level
    ledger.  Both counts now travel with the event, and the reason says which
    scope is the zero one."""

    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

    from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore
    from netsec_control_plane.app_helpers import _distill_evidence_learned_pass

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-learn-scope", root_domains=("example.test",))
    )
    host_run = _Run()
    host_run.run_id = "run-learn-scope"
    host_run.mission_id = ""
    host_run.conversation_id = ""
    host_run.graph_run_id = ""

    added, event = _distill_evidence_learned_pass(
        store=store,
        engagement_id="eng-learn-scope",
        host_run=host_run,
        events=(),
    )

    assert added == 0
    payload = event.payload
    assert payload["host_confirmed_row_count"] == 0
    assert payload["engagement_accepted_finding_count"] == 0
    assert "Host run" in payload["reason"]
    assert "engagement-level accepted finding claims" in payload["reason"]


def test_evidence_learned_rows_only_approved(tmp_store):
    entries = [
        {"entry_id": "e1", "kind": "pattern", "component": "apache", "versions": ["2.4.25"], "category": "sqli", "cwe": "CWE-89", "status": "candidate"},
        {"entry_id": "e2", "kind": "pattern", "component": "apache", "versions": ["2.4.25"], "category": "lfi", "cwe": "CWE-98", "status": "approved"},
    ]
    el._write_evidence_learned(entries)
    rows = el.evidence_learned_rows("apache", "2.4.25")
    assert len(rows) == 1 and rows[0]["entry_id"] == "e2"
    assert el.suggested_learning_summary("apache", "2.4.25") != ""


def test_the_distiller_reads_the_runs_accepted_findings_not_one_lanes_rows() -> None:
    """Learning reads what the run confirmed -- the ledger's answer, not a row shape.

    Measured 2026-09-19 on the first full acceptance run: the Host validation extractor
    returned 0 rows while the ledger held four accepted findings (SQL injection,
    information disclosure, authentication, autoindex), so the distiller reported
    "nothing to distil" about a run that had confirmed vulnerabilities.
    """

    from types import SimpleNamespace

    from netsec_control_plane.app_helpers import _distillable_confirmed_findings

    events = (
        SimpleNamespace(
            event_type="agent_runtime.obligation_experiment",
            payload={
                "obligation_id": "obligation:web:endpoint:http://h/vulnerabilities/sqli::::sqli",
                "unit": "http://h/vulnerabilities/sqli",
                "claim_class": "sqli",
                "plan": {
                    "method": "GET",
                    "url": "http://h/vulnerabilities/sqli/?id=1'",
                    "planned_by": "model",
                },
                "observation": {"ok": True, "status": 200},
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.evidence_judgement_recorded",
            payload={
                "evidence_judgements": [
                    {
                        "claim_id": "obligation:web:endpoint:http://h/vulnerabilities/sqli::::sqli",
                        "claim_kind": "finding",
                        "class": "sql_injection",
                        "target": "http://h/vulnerabilities/sqli",
                        "status": "accepted",
                        "evidence_refs": ["netsec://obligation-experiment/obligation:web:endpoint:http://h/vulnerabilities/sqli::::sqli"],
                        "evidence_shape": "readback",
                        "reason": "the query result came back",
                    }
                ]
            },
        ),
    )

    rows = _distillable_confirmed_findings(events)

    assert len(rows) == 1, rows
    assert rows[0]["status"] == "confirmed"
    # The class is the canonical spelling of what the judge accepted.
    assert rows[0]["category"] == "sqli"
    assert rows[0]["evidence_refs"]
    # The reproduction step is what ran, not a template.
    assert rows[0]["poc"] == "GET http://h/vulnerabilities/sqli/?id=1'"

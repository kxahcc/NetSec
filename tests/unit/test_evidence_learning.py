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


def test_extract_payload_candidates_category_level():
    assert any("' AND" in p or "--" in p for p in el._extract_payload_candidates("sqli", "curl http://x/?id=1%27 AND %271%27=%271", ""))
    assert any("<script" in p for p in el._extract_payload_candidates("xss", "curl http://x/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ""))
    assert any(";" in p for p in el._extract_payload_candidates("command_injection", "curl -d ip=127.0.0.1;id http://x/exec/", ""))
    assert any("etc/passwd" in p.lower() or ".." in p for p in el._extract_payload_candidates("lfi", "curl http://x/fi/?page=../../etc/passwd", ""))


def test_distill_writes_pattern_and_payload_candidates(tmp_store, monkeypatch):
    import netsec_control_plane.payload_generator as pg
    learned_path = tmp_store / "payload-learned.json"
    monkeypatch.setattr(pg, "_learned_payload_path", lambda: learned_path)
    run = _Run()
    findings = [
        _finding("sqli", "CWE-89", "SQL 注入（布尔差异）", "curl http://x/?id=1' AND '1'='1 -- -", "id=1 vs id=1' AND '1'='2"),
        _finding("command_injection", "CWE-78", "命令注入", "curl -d ip=127.0.0.1;id http://x/exec/", "uid=33"),
    ]
    added = el.distill_evidence_learned(engagement_id="eng_test", host_run=run, findings=findings)
    assert added >= 2
    entries = el._read_evidence_learned()
    assert any(e["component"] == "apache" and e["category"] == "sqli" for e in entries)
    assert all(e["status"] == "candidate" for e in entries)
    assert not any(e["component"] in {"debian", "dvwa", "dvwa 1.10"} for e in entries)
    # payload-learned candidates written through auto_learn_payload_candidates
    assert learned_path.is_file()


def test_a_zero_distillation_says_why(tmp_store, monkeypatch):
    """F52: both live runs recorded ``added_entries: 0`` and nothing else."""

    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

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


def test_the_zero_distillation_names_the_scope_it_read(tmp_store, monkeypatch):
    """F83 (r22 2026-09-17): the message said "no confirmed finding in this run"
    while the function only ever read this Host run's validation rows -- and the
    run's report later published confirmed findings from the engagement-level
    ledger.  Both counts now travel with the event, and the reason says which
    scope is the zero one."""

    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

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

# -*- coding: utf-8 -*-
"""Probe spec registry tests (agent-proposed specs, validation, review)."""
import pytest

from netsec_control_plane import probe_spec_registry as reg


class _FakeEvent:
    def __init__(self, payload):
        self.payload = payload


@pytest.fixture()
def tmp_registry(tmp_path, monkeypatch):
    monkeypatch.setattr(reg, "CANDIDATES_PATH", tmp_path / "probe-spec-candidates.json")
    monkeypatch.setattr(reg, "PROBE_SPECS_PATH", tmp_path / "probe-specs.yaml")
    reg.PROBE_SPECS_PATH.write_text("schema_version: netsec.probe_specs/1\nspecs: {}\n", encoding="utf-8")
    yield tmp_path


def _valid_spec():
    return {
        "class": "graphql_introspection",
        "probe_template": "POST /graphql with query introspection; confirm schema fields returned; bounded single request.",
        "verdict_markers": ["GRAPHQL_INTROSPECTION_CONFIRMED"],
        "category": "info_disclosure",
        "cwe": "CWE-200",
        "risk_level": "low",
        "evidence_standard": "response contains __schema",
        "reason": "graphql endpoint observed",
        "source_engagement": "eng_test",
    }


def test_validate_accepts_valid_and_rejects_bad(tmp_registry):
    assert reg.validate_proposed_spec(_valid_spec()) == []
    bad = dict(_valid_spec())
    bad["class"] = "GraphQL"  # uppercase invalid
    assert reg.validate_proposed_spec(bad)
    unsafe = dict(_valid_spec())
    unsafe["probe_template"] = "run rm -rf / on target"
    assert reg.validate_proposed_spec(unsafe)
    no_marker = dict(_valid_spec())
    no_marker["verdict_markers"] = ["FOO"]
    assert reg.validate_proposed_spec(no_marker)


def test_process_persists_and_dedupes_candidates(tmp_registry):
    ev = _FakeEvent({"proposed_probe_specs": [_valid_spec(), dict(_valid_spec(), **{"class": "bad Class"})]})
    added = reg.process_proposed_specs([ev])
    assert added == 2
    cands = reg.list_candidates()
    assert any(c["class"] == "graphql_introspection" and c["status"] == "validated" for c in cands)
    assert any(c["status"] == "invalid" for c in cands)
    # dedupe: same class+engagement again adds nothing
    added2 = reg.process_proposed_specs([ev])
    assert added2 == 0


def test_approved_spec_becomes_confirmable_by_completion_layer(tmp_registry, monkeypatch):
    from netsec_control_plane import evidence_signals

    ev = _FakeEvent({"proposed_probe_specs": [_valid_spec()]})
    reg.process_proposed_specs([ev])
    cid = reg.list_candidates()[0]["candidate_id"]
    reg.approve_candidate(cid)
    # The completion layer extends its verdict registry from the approved YAML.
    evidence_signals._extend_registry_from_approved_specs()
    envelope = {
        "tool_id": "kali_bash_exec",
        "command": "curl http://x/graphql",
        "summary": "GRAPHQL_INTROSPECTION_CONFIRMED schema fields returned",
        "request_arguments": {"url": "http://x/graphql"},
        "evidence_refs": [{"evidence_id": "ev_custom_1"}],
        "artifact_refs": [],
    }
    class _Ev:
        payload = {"tool_result_envelopes": [envelope]}
    found = evidence_signals.collect_signal_findings((_Ev(),))
    assert any(f["signal"] == "graphql_introspection" for f in found)


def test_approve_writes_yaml_and_reject_removes(tmp_registry):
    ev = _FakeEvent({"proposed_probe_specs": [_valid_spec()]})
    reg.process_proposed_specs([ev])
    cid = reg.list_candidates()[0]["candidate_id"]
    approved = reg.approve_candidate(cid)
    assert approved["status"] == "approved"
    specs = reg.load_probe_specs()
    assert "graphql_introspection" in specs
    assert "GRAPHQL_INTROSPECTION_CONFIRMED" in specs["graphql_introspection"]["verdict_markers"]
    # reject another
    ev2 = _FakeEvent({"proposed_probe_specs": [dict(_valid_spec(), **{"class": "ssrf_probe"})]})
    reg.process_proposed_specs([ev2])
    cid2 = next(c["candidate_id"] for c in reg.list_candidates() if c["class"] == "ssrf_probe")
    reg.reject_candidate(cid2)
    assert not any(c["class"] == "ssrf_probe" for c in reg.list_candidates())


def _executable_spec():
    return dict(
        _valid_spec(),
        **{
            "class": "graphql_introspection_http",
            "verdict_markers": ["GRAPHQL_INTROSPECTION_HTTP_CONFIRMED"],
            "url_hint": ["/graphql", "graphql"],
            "executor": {
                "kind": "http_marker",
                # The bounded adapter is read-only by design: GET/HEAD only.
                "method": "GET",
                "response_markers": ["__schema"],
                "status_codes": [200],
            },
        },
    )


def test_executor_keeps_only_bounded_http_adapter(tmp_registry):
    """executor 不能变成任意命令执行；只用 http_marker + GET/HEAD 白名单。"""
    spec = _executable_spec()
    spec["executor"]["kind"] = "shell"
    assert any("executor.kind" in error for error in reg.validate_proposed_spec(spec))

    spec = _executable_spec()
    spec["executor"]["method"] = "DELETE"
    assert any("GET or HEAD" in error for error in reg.validate_proposed_spec(spec))

    spec = _executable_spec()
    spec["executor"]["response_markers"] = []
    assert any("response_markers" in error for error in reg.validate_proposed_spec(spec))

    spec = _executable_spec()
    spec["url_hint"] = []
    assert any("url_hint" in error for error in reg.validate_proposed_spec(spec))

    builtin = dict(_valid_spec(), **{"class": "dom_xss"})
    assert any("built-in" in error for error in reg.validate_proposed_spec(builtin))


def test_executable_specs_preserve_hints_and_expose_execution_mode(tmp_registry):
    """url_hint/executor 经候选清洗、YAML 持久化到 API 行都不丢失。"""
    reg.process_proposed_specs([_FakeEvent({"proposed_probe_specs": [_executable_spec()]})])
    candidate = reg.list_candidates()[0]
    assert candidate["url_hint"] == ["/graphql", "graphql"]
    assert candidate["execution_mode"] == "bounded_http_marker"

    reg.approve_candidate(candidate["candidate_id"])
    stored = reg.load_probe_specs()["graphql_introspection_http"]
    assert stored["url_hint"] == ["/graphql", "graphql"]
    assert stored["executor"]["kind"] == "http_marker"
    assert stored["execution_mode"] == "bounded_http_marker"

    merged = reg.merged_probe_specs()
    assert reg.probe_spec_execution_mode(merged["graphql_introspection_http"]) == "bounded_http_marker"
    for builtin in ("weak_session", "dom_xss", "setup_unauth"):
        assert reg.probe_spec_execution_mode(merged[builtin], spec_key=builtin) == "builtin_deterministic"


def test_guidance_only_specs_are_never_executed(tmp_registry, monkeypatch):
    """没有可执行适配器的规格只能给 Agent 指导，系统不得自动运行。"""
    from netsec_control_plane import capability_probe_executor as cpe

    def _fail_http(*_args, **_kwargs):  # pragma: no cover - must never be called
        raise AssertionError("guidance-only spec must not open a connection")

    monkeypatch.setattr(cpe, "_http_open", _fail_http)
    reg.process_proposed_specs([_FakeEvent({"proposed_probe_specs": [_valid_spec()]})])
    reg.approve_candidate(reg.list_candidates()[0]["candidate_id"])

    outcome = cpe.run_class_probe(
        "graphql_introspection",
        "http://target/graphql",
        base_url="http://target",
    )

    assert outcome.ok is False
    assert "guidance-only" in outcome.summary


def test_bounded_http_marker_spec_is_executed_with_bounded_adapter(tmp_registry, monkeypatch):
    from netsec_control_plane import capability_probe_executor as cpe

    calls: list[tuple[str, str]] = []

    def _fake_http(url, *, method=None, **_kwargs):
        calls.append((str(method), url))
        return 200, [], "<html>__schema { queryType }</html>"

    monkeypatch.setattr(cpe, "_http_open", _fake_http)
    reg.process_proposed_specs([_FakeEvent({"proposed_probe_specs": [_executable_spec()]})])
    reg.approve_candidate(reg.list_candidates()[0]["candidate_id"])

    outcome = cpe.run_class_probe(
        "graphql_introspection_http",
        "http://target/graphql",
        base_url="http://target",
    )

    assert calls == [("GET", "http://target/graphql")]
    assert outcome.ok is True
    assert "GRAPHQL_INTROSPECTION_HTTP_CONFIRMED" in outcome.markers


def test_discover_spec_urls_matches_url_hints(tmp_registry):
    from netsec_control_plane import capability_probe_executor as cpe

    events = [
        _FakeEvent({"summary": "observed http://target/graphql and http://target/login"}),
        _FakeEvent({"summary": "noise http://target/other"}),
    ]
    spec = reg.normalize_probe_spec_lists(_executable_spec())[1] is not None
    hints, executor = reg.normalize_probe_spec_lists(_executable_spec())
    assert spec is True and executor is not None

    found = cpe.discover_spec_urls(events, "graphql_introspection_http", {"url_hint": hints})

    assert found == ["http://target/graphql"]

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.cve_intel import (  # noqa: E402
    CveIntelStore,
    CveLookupRequest,
    lookup_cve_candidates,
)


def test_curated_lookup_matches_known_vulnerable_versions() -> None:
    jquery = lookup_cve_candidates("jquery", "1.11.3")
    cve_ids = {item["cve_id"] for item in jquery}
    assert "CVE-2020-11022" in cve_ids
    assert "CVE-2020-11023" in cve_ids

    apache = lookup_cve_candidates("apache-httpd", "2.4.49")
    assert {item["cve_id"] for item in apache} == {"CVE-2021-41773", "CVE-2021-42013"}

    assert lookup_cve_candidates("jquery", "3.7.1") == ()
    assert lookup_cve_candidates("unknown-component", "1.0") == ()


def test_curated_lookup_extends_with_knowledge_source(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("NETSEC_CVE_LEARNED_PATH", str(tmp_path / "cve-learned.json"))
    calls: list[tuple[str, str]] = []

    def knowledge_lookup(component: str, version: str) -> list[dict]:
        calls.append((component, version))
        return [{"cve_id": "CVE-2099-0001", "severity": "high", "summary": "external finding"}]

    results = lookup_cve_candidates(
        "custom-app",
        "9.9",
        knowledge_lookup=knowledge_lookup,
    )
    assert calls == [("custom-app", "9.9")]
    assert results[0]["cve_id"] == "CVE-2099-0001"
    assert results[0]["source"] == "knowledge"


def test_external_lookup_auto_learns_and_approved_entries_join_baseline(tmp_path, monkeypatch) -> None:
    from netsec_control_plane.cve_intel import (
        _read_learned_entries,
        _write_learned_entries,
        lookup_cve_candidates,
    )

    monkeypatch.setenv("NETSEC_CVE_LEARNED_PATH", str(tmp_path / "cve-learned.json"))

    def knowledge_lookup(component: str, version: str) -> list[dict]:
        return [{"cve_id": "CVE-2099-0002", "severity": "critical", "summary": "external-only"}]

    # first lookup: external candidate is persisted as a candidate
    results = lookup_cve_candidates("custom-lib", "2.1", knowledge_lookup=knowledge_lookup)
    assert results[0]["cve_id"] == "CVE-2099-0002"
    learned = _read_learned_entries()
    assert any(
        e["component"] == "custom-lib" and e["cves"][0]["id"] == "CVE-2099-0002" and e["status"] == "candidate"
        for e in learned
    )

    # candidate-only entries do not yet join the baseline
    assert lookup_cve_candidates("custom-lib", "2.1") == ()

    # after operator approval the entry joins the deterministic baseline
    for entry in learned:
        entry["status"] = "approved"
    _write_learned_entries(learned)
    approved = lookup_cve_candidates("custom-lib", "2.1")
    assert {item["cve_id"] for item in approved} == {"CVE-2099-0002"}
    assert approved[0]["source"] == "knowledge"


def test_cve_intel_store_caches_lookup(tmp_path: Path) -> None:
    store = CveIntelStore(tmp_path / "cve-intel.json")
    request = CveLookupRequest(component="jquery", version="1.11.3")
    calls: list[str] = []

    def knowledge_lookup(component: str, version: str) -> list[dict]:
        calls.append(component)
        return []

    first = store.lookup("eng-1", request, knowledge_lookup=knowledge_lookup)
    assert first.cached is False
    assert first.count == 2

    second = store.lookup("eng-1", request, knowledge_lookup=knowledge_lookup)
    assert second.cached is True
    assert second.count == 2
    assert len(calls) == 1

    cached = store.list_candidates("eng-1")
    assert len(cached) == 2
    assert all(item.engagement_id == "eng-1" for item in cached)


def test_approve_persists_mapping_into_curated_baseline(tmp_path, monkeypatch) -> None:
    import json as _json
    from netsec_control_plane.cve_intel import (
        _merge_into_curated,
        _read_learned_entries,
        _write_learned_entries,
        lookup_cve_candidates,
    )

    curated_path = tmp_path / "cve-curated.json"
    curated_path.write_text(
        _json.dumps({"schema_version": "netsec.cve_curated/1", "entries": []}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_CVE_CURATED_PATH", str(curated_path))
    monkeypatch.setenv("NETSEC_CVE_LEARNED_PATH", str(tmp_path / "cve-learned.json"))

    # approved mapping written by the approve endpoint path
    _merge_into_curated(
        "custom-lib",
        ["2.1"],
        [{"id": "CVE-2099-0002", "severity": "critical", "summary": "external-only"}],
    )
    payload = _json.loads(curated_path.read_text(encoding="utf-8"))
    entries = payload["entries"]
    assert any(e["component"] == "custom-lib" and e["cves"][0]["id"] == "CVE-2099-0002" for e in entries)

    # subsequent lookup hits without any knowledge source
    assert {item["cve_id"] for item in lookup_cve_candidates("custom-lib", "2.1")} == {"CVE-2099-0002"}


def test_cve_learning_rejects_malformed_ids(tmp_path, monkeypatch) -> None:
    from netsec_control_plane.cve_intel import _read_learned_entries, lookup_cve_candidates

    monkeypatch.setenv("NETSEC_CVE_LEARNED_PATH", str(tmp_path / "cve-learned.json"))
    monkeypatch.setenv("NETSEC_CVE_CURATED_PATH", str(tmp_path / "cve-curated.json"))
    (tmp_path / "cve-curated.json").write_text(
        '{"schema_version": "netsec.cve_curated/1", "entries": []}', encoding="utf-8"
    )

    def knowledge_lookup(component, version):
        return [
            {"cve_id": "not-a-cve", "severity": "high", "summary": "bad id"},
            {"cve_id": "CVE-2024-1234", "severity": "critical", "summary": "valid"},
        ]

    lookup_cve_candidates("custom-lib", "1.0", knowledge_lookup=knowledge_lookup)
    learned = _read_learned_entries()
    ids = [c["id"] for e in learned for c in e.get("cves", ())]
    assert "CVE-2024-1234" in ids
    assert "not-a-cve" not in ids


def test_cve_baseline_is_external_only_and_missing_file_fails_fast(tmp_path, monkeypatch) -> None:
    import pytest
    from netsec_control_plane import cve_intel

    assert not hasattr(cve_intel, "_CURATED_CVE_TABLE"), "embedded CVE baseline must not exist in code"
    missing = tmp_path / "missing-cve-curated.json"
    monkeypatch.setenv("NETSEC_CVE_CURATED_PATH", str(missing))
    with pytest.raises(FileNotFoundError):
        cve_intel.lookup_cve_candidates("jquery", "1.11.3")


def test_cve_curated_cache_is_path_keyed(tmp_path, monkeypatch) -> None:
    import json as _json
    from netsec_control_plane.cve_intel import lookup_cve_candidates

    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text(
        _json.dumps({"schema_version": "netsec.cve_curated/1", "entries": [{"component": "alpha", "versions": ["1"], "cves": [{"id": "CVE-2099-0101", "severity": "high", "summary": "a"}]}]}),
        encoding="utf-8",
    )
    b.write_text(
        _json.dumps({"schema_version": "netsec.cve_curated/1", "entries": [{"component": "beta", "versions": ["1"], "cves": [{"id": "CVE-2099-0102", "severity": "high", "summary": "b"}]}]}),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_CVE_CURATED_PATH", str(a))
    assert {item["cve_id"] for item in lookup_cve_candidates("alpha", "1")} == {"CVE-2099-0101"}
    monkeypatch.setenv("NETSEC_CVE_CURATED_PATH", str(b))
    assert {item["cve_id"] for item in lookup_cve_candidates("beta", "1")} == {"CVE-2099-0102"}

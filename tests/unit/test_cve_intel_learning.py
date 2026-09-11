# -*- coding: utf-8 -*-
"""CVE lookup cache engagement-scope regression tests."""
import json

import pytest

from netsec_control_plane.cve_intel import CveIntelStore, CveLookupRequest


@pytest.fixture()
def store(tmp_path, monkeypatch):
    path = tmp_path / "cve-intel.json"
    path.write_text(json.dumps({"candidates": [], "cache": {}}), encoding="utf-8")
    return CveIntelStore(path)


def test_lookup_recomputes_when_cached_ids_belong_to_another_engagement(store, monkeypatch):
    from netsec_control_plane import cve_intel
    from netsec_control_plane import evidence_learning as el
    monkeypatch.setattr(el, "EVIDENCE_LEARNED_PATH", store.path.parent / "evidence-learned.json")
    monkeypatch.setattr(
        cve_intel,
        "lookup_cve_candidates",
        lambda component, version, knowledge_lookup=None: [
            {"cve_id": "CVE-2026-0001", "severity": "high", "summary": "test", "source": "test", "confidence": "high"}
        ],
    )
    req = CveLookupRequest(component="apache", version="2.4.25", fingerprint_snapshot={})
    r1 = store.lookup("eng_a", req)
    assert not r1.cached and r1.count >= 1
    # second call within TTL hits cache for eng_a
    r2 = store.lookup("eng_a", req)
    assert r2.cached and r2.count >= 1
    # different engagement must not return the cached ids (empty hit) - it
    # recomputes fresh candidates for that engagement instead
    r3 = store.lookup("eng_b", req)
    assert r3.cached is False
    assert r3.count >= 1

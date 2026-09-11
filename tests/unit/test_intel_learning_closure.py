# -*- coding: utf-8 -*-
"""情报治理四条路径的闭环契约（CVE / Payload / 证据模式）。

每条路径都必须独立：CVE 只允许合法 CVE 标识；证据模式表达验证经验、绝不伪装
成 CVE；Payload 学习走「候选 -> 人工审核 -> 基线 -> payload_generate -> 后续
目标重新验证」，候选阶段不得被工具直接检索。
"""
from __future__ import annotations

import json
import re

import pytest

from netsec_control_plane import cve_intel
from netsec_control_plane import evidence_learning as el
from netsec_control_plane import payload_generator as pg
from netsec_control_plane.cve_intel import CveIntelStore, CveLookupRequest

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@pytest.fixture()
def isolated_learning(tmp_path, monkeypatch):
    curated = tmp_path / "cve-curated.json"
    curated.write_text(json.dumps({"entries": []}), encoding="utf-8")
    learned = tmp_path / "cve-learned.json"
    learned.write_text("[]", encoding="utf-8")
    payload_library = tmp_path / "payload-library.json"
    payload_library.write_text(
        json.dumps({"schema_version": "netsec.payload_library/1", "classes": {}}),
        encoding="utf-8",
    )
    payload_learned = tmp_path / "payload-learned.json"

    monkeypatch.setattr(cve_intel, "_curated_path", lambda: curated)
    monkeypatch.setattr(cve_intel, "_learned_path", lambda: learned)
    monkeypatch.setattr(el, "EVIDENCE_LEARNED_PATH", tmp_path / "evidence-learned.json")
    monkeypatch.setattr(pg, "_library_path", lambda: payload_library)
    monkeypatch.setattr(pg, "_learned_payload_path", lambda: payload_learned)
    cve_intel._curated_table_cache = None
    pg._payload_library_cache = None
    yield tmp_path
    cve_intel._curated_table_cache = None
    pg._payload_library_cache = None


def test_cve_lookup_returns_only_real_cve_ids(isolated_learning):
    """证据模式与 CWE/类别绝不能出现在 cve_lookup 结果里。"""
    el._write_evidence_learned(
        [
            {
                "entry_id": "ev-pattern-1",
                "kind": "pattern",
                "component": "apache",
                "versions": ["2.4.25"],
                "category": "sqli",
                "cwe": "CWE-89",
                "title": "apache sqli pattern",
                "status": "approved",
            }
        ]
    )

    rows = cve_intel.lookup_cve_candidates("apache", "2.4.25")

    assert all(CVE_ID_RE.fullmatch(str(row.get("cve_id") or "")) for row in rows)
    assert not any(str(row.get("source") or "") == "evidence_learned" for row in rows)
    assert not any(str(row.get("cve_id") or "").startswith("CWE-") for row in rows)


def test_cve_cache_is_invalidated_when_a_new_mapping_is_approved(isolated_learning):
    """缓存不能隐藏后来批准的新 CVE 映射。"""
    _write_curated(
        isolated_learning / "cve-curated.json",
        [
            {
                "component": "apache",
                "versions": ["2.4.25"],
                "source": "local_curated",
                "cves": [{"id": "CVE-2021-41773", "severity": "critical", "summary": "baseline"}],
            }
        ],
    )
    store_path = isolated_learning / "cve-intel.json"
    store_path.write_text(json.dumps({"candidates": [], "cache": {}}), encoding="utf-8")
    store = CveIntelStore(store_path)
    request = CveLookupRequest(component="apache", version="2.4.25", fingerprint_snapshot={})

    first = store.lookup("eng_a", request)
    assert first.cached is False
    assert store.lookup("eng_a", request).cached is True

    (isolated_learning / "cve-learned.json").write_text(
        json.dumps(
            [
                {
                    "entry_id": "learned-1",
                    "component": "apache",
                    "versions": ["2.4.25"],
                    "cves": [
                        {"id": "CVE-2026-12345", "severity": "high", "summary": "newly approved"}
                    ],
                    "status": "approved",
                }
            ]
        ),
        encoding="utf-8",
    )

    refreshed = store.lookup("eng_a", request)

    assert refreshed.cached is False, "a newly approved mapping must bust the cache"
    assert any(
        (row.get("cve_id") if isinstance(row, dict) else getattr(row, "cve_id", ""))
        == "CVE-2026-12345"
        for row in refreshed.candidates
    )


def test_payload_learning_is_candidate_until_approved(isolated_learning):
    """payload_generate 只能检索已批准素材，候选阶段不可见。"""
    added = pg.auto_learn_payload_candidates(
        [{"payload_class": "sqli", "value": "' OR SLEEP(5)-- -", "source": "agent_validation"}]
    )
    assert added == 1
    entries = pg._read_learned_payloads()
    assert entries and all(entry["status"] == "candidate" for entry in entries)
    assert pg.generate_payloads("sqli") == (), "candidates must not be tool-visible"

    entry = entries[0]
    entry["status"] = "approved"
    pg._write_learned_payloads([entry])
    pg._merge_into_payload_library("sqli", [{"name": entry["name"], "value": entry["value"]}])

    generated = pg.generate_payloads("sqli")
    assert "' OR SLEEP(5)-- -" in [item["value"] for item in generated]
    assert any(item["source"] == "learned" for item in generated)


def test_payload_entries_carry_no_finding_verdict(isolated_learning):
    """Payload 学习条目是素材，不是漏洞结论。"""
    pg.auto_learn_payload_candidates(
        [{"payload_class": "xss", "value": "<svg/onload=1>", "source": "agent_validation"}]
    )
    entry = pg._read_learned_payloads()[0]
    for forbidden in ("severity", "cwe", "verdict", "confirmed", "finding_id"):
        assert forbidden not in entry
    assert entry["status"] == "candidate"


def test_host_guidance_surfaces_approved_evidence_patterns(isolated_learning):
    """Host 深测必须真正读到已批准的证据模式（模型可见），而不是只存在库里。"""
    from netsec_control_plane.app import _host_stage_guidance
    from netsec_control_plane.engagements import EngagementCreateRequest
    from netsec_control_plane.store import InMemoryControlPlaneStore
    from netsec_v2_contracts import (
        AssetType,
        HostRunRecord,
        PentestHandoff,
        PentestTarget,
        RunIsolation,
    )
    from netsec_web_intel_agent import DiscoveredAsset

    el._write_evidence_learned(
        [
            {
                "entry_id": "ev-pattern-host",
                "kind": "pattern",
                "component": "apache",
                "versions": ["2.4.25"],
                "category": "sqli",
                "cwe": "CWE-89",
                "title": "apache sqli readback pattern",
                "verification": "compare boolean responses before claiming",
                "status": "approved",
            }
        ]
    )
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-evidence-pattern", root_domains=("target.test",))
    )
    discovered = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.URL,
                value="http://target.test/",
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
            run_id="evidence-pattern-1",
            engagement_id=engagement.engagement_id,
            handoff=PentestHandoff(
                handoff_id="handoff-evidence-pattern-1",
                source_package_id="pkg-evidence-pattern-1",
                target=PentestTarget(asset_id=asset_id, host="target.test", url="http://target.test/"),
                approved_asset_ids=(asset_id,),
                scope_snapshot=record.scope_snapshot,
                run_isolation=RunIsolation(
                    run_namespace="evidence-pattern-1",
                    evidence_namespace="evidence-evidence-pattern-1",
                    approval_queue_id="approval-evidence-pattern-1",
                ),
                service_findings=({"technologies": ["Apache/2.4.25 (Debian)"]},),
            ),
        ),
        actor="operator",
    )

    from netsec_v2_contracts import AgentEvent

    events = (
        AgentEvent(
            event_id="evt-evidence-pattern-1",
            engagement_id=engagement.engagement_id,
            event_type="agent_runtime.tool_call_completed",
            actor="embedded_agent_worker",
            run_id=host_run.run_id,
            payload={"tool_id": "curl_http_probe", "status": "completed", "summary": "baseline probe"},
        ),
    )
    guidance = _host_stage_guidance(
        engagement.engagement_id,
        host_run.run_id,
        "command_primitive_verification",
        None,
        list(events),
        active_store=store,
    )

    feedback = str(guidance.get("feedback") or "")
    assert "apache sqli readback pattern" in feedback
    assert "不进入 cve_lookup" not in feedback


def test_evidence_learning_lookup_route_is_independent_of_cve(isolated_learning):
    """证据模式有独立检索接口，且明确标记不进入 cve_lookup。"""
    from fastapi.testclient import TestClient

    from netsec_control_plane import create_app

    el._write_evidence_learned(
        [
            {
                "entry_id": "ev-lookup-1",
                "kind": "pattern",
                "component": "apache",
                "versions": ["2.4.25"],
                "category": "lfi",
                "cwe": "CWE-98",
                "title": "apache lfi readback",
                "verification": "read /etc/passwd via page parameter",
                "status": "approved",
            }
        ]
    )
    client = TestClient(create_app())

    response = client.get(
        "/evidence-learning:lookup",
        params={"component": "apache", "version": "2.4.25"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["kind"] == "evidence_pattern"
    assert payload["cve_lookup_eligible"] is False
    assert payload["count"] == 1
    entry = payload["entries"][0]
    assert entry["category"] == "lfi"
    assert "cve_id" not in entry


def _write_curated(path, entries):
    path.write_text(json.dumps({"entries": entries}), encoding="utf-8")
    cve_intel._curated_table_cache = None

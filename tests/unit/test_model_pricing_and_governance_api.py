from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402


def test_model_pricing_catalog_endpoint_serves_current_models(monkeypatch) -> None:
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "true")
    client = TestClient(create_app(store=InMemoryControlPlaneStore(), settings=ServerSettings(host="127.0.0.1", port=8000)))
    response = client.get("/model-pricing")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_version"] == "netsec.model_pricing/1"
    models = {entry["model"]: entry for entry in payload["models"]}
    assert "gpt-5.6-terra" in models
    assert "gpt-5.4" in models
    assert "gpt-5.4-mini" in models
    assert "gpt-5.4-nano" in models
    # DeepSeek-V4.1-Flash is published as `deepseek-flash`; the legacy
    # `deepseek-v4-flash` alias is still routed to it but marked legacy, so it
    # is intentionally absent from the picker's current-model catalog.
    assert "deepseek-flash" in models
    assert "claude-opus-5" in models
    assert "gemini-3.6-flash" in models
    assert all("input" in entry and "output" in entry and "cache_hit" in entry for entry in payload["models"])
    # the Web catalog only ever exposes current models; retired/legacy
    # entries are archived for historical attribution and never offered
    assert all(entry["status"] == "current" for entry in payload["models"])
    for gone in (
        "gpt-5.2",
        "gpt-5",
        "gpt-5-mini",
        "gpt-5-nano",
        "gpt-4o",
        "gpt-4o-mini",
        "deepseek-chat",
        "deepseek-reasoner",
        "claude-opus-4.8",
        "claude-sonnet-4.5",
        "gemini-2.5-pro",
        "o3",
        "o4-mini",
    ):
        assert gone not in models
    # bare catalog entries (family-only) get completed rates
    qwen_plus = models["qwen-plus"]
    assert qwen_plus["status"] == "current"
    assert qwen_plus["input"] == 0.4 and qwen_plus["output"] == 1.6 and qwen_plus["cache_hit"] == 0.04
    local = models["ollama/deepseek-r1:14b"]
    assert local["input"] == 0.0 and local["output"] == 0.0


def test_learned_payload_admin_flow_via_api(tmp_path, monkeypatch) -> None:
    store = InMemoryControlPlaneStore()
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(tmp_path / "payload-library.json"))
    monkeypatch.setenv("NETSEC_PAYLOAD_LEARNED_PATH", str(tmp_path / "payload-learned.json"))
    (tmp_path / "payload-library.json").write_text(
        json.dumps({"schema_version": "netsec.payload_library/1", "classes": {}}), encoding="utf-8"
    )
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))

    submitted = client.post(
        "/payloads:learned",
        json={"payload_class": "sqli", "value": "' OR 1=1--", "source": "operator", "reason": "unit"},
    )
    assert submitted.status_code == 200, submitted.text
    entry_id = submitted.json()["entry_id"]

    listed = client.get("/payloads:learned").json()
    assert any(e["entry_id"] == entry_id and e["status"] == "candidate" for e in listed["entries"])

    # approval writes into the reviewed baseline data file
    approved = client.post(f"/payloads:learned/{entry_id}:approve")
    assert approved.status_code == 200, approved.text
    baseline = json.loads((tmp_path / "payload-library.json").read_text(encoding="utf-8"))
    assert any(c["value"] == "' OR 1=1--" for c in baseline["classes"]["sqli"])

    # the generated payload tool now includes the approved value
    from netsec_control_plane.payload_generator import generate_payloads

    assert any(item["value"] == "' OR 1=1--" for item in generate_payloads("sqli"))

    rejected = client.post("/payloads:learned/not-an-entry:reject")
    assert rejected.status_code == 400


def test_learned_cve_admin_flow_via_api(tmp_path, monkeypatch) -> None:
    store = InMemoryControlPlaneStore()
    monkeypatch.setenv("NETSEC_CVE_CURATED_PATH", str(tmp_path / "cve-curated.json"))
    monkeypatch.setenv("NETSEC_CVE_LEARNED_PATH", str(tmp_path / "cve-learned.json"))
    (tmp_path / "cve-curated.json").write_text(
        json.dumps({"schema_version": "netsec.cve_curated/1", "entries": []}), encoding="utf-8"
    )
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))

    # seed a learned candidate exactly as the lookup loop does
    from netsec_control_plane.cve_intel import _write_learned_entries

    _write_learned_entries(
        [
            {
                "entry_id": "learned-custom",
                "component": "custom-lib",
                "versions": ["2.1"],
                "cves": [{"id": "CVE-2099-0002", "severity": "critical", "summary": "external"}],
                "source": "knowledge",
                "status": "candidate",
                "learned_at": "now",
            }
        ]
    )

    listed = client.get("/cve-intel/learned").json()
    assert listed["entries"][0]["entry_id"] == "learned-custom"

    approved = client.post("/cve-intel/learned/learned-custom:approve")
    assert approved.status_code == 200, approved.text
    baseline = json.loads((tmp_path / "cve-curated.json").read_text(encoding="utf-8"))
    assert baseline["entries"][0]["component"] == "custom-lib"

    from netsec_control_plane.cve_intel import lookup_cve_candidates

    assert {item["cve_id"] for item in lookup_cve_candidates("custom-lib", "2.1")} == {"CVE-2099-0002"}

def test_governance_lists_baseline_as_approved(monkeypatch, tmp_path) -> None:
    """The governance list must include the reviewed baseline as approved
    entries, and learned approved entries must dedupe against baseline rows."""
    import json as _json
    from pathlib import Path as _Path

    baseline = _Path(__file__).resolve().parents[2] / "configs" / "shared" / "cve-curated.json"
    monkeypatch.setenv("NETSEC_CVE_CURATED_PATH", str(baseline))
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(_Path(__file__).resolve().parents[2] / "configs" / "payload-library.json"))
    learned = tmp_path / "cve-learned.json"
    learned.write_text(
        _json.dumps(
            [
                {
                    "entry_id": "learned-approved-1",
                    "component": "jquery",
                    "versions": ["3.5"],
                    "cves": [{"id": "CVE-2020-11022", "severity": "high", "summary": "already approved"}],
                    "source": "cve_mcp",
                    "status": "approved",
                    "learned_at": "now",
                }
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_CVE_LEARNED_PATH", str(learned))
    client = TestClient(create_app(store=InMemoryControlPlaneStore(), settings=ServerSettings(host="127.0.0.1", port=8000)))

    cve = client.get("/cve-intel/learned")
    assert cve.status_code == 200
    entries = cve.json()["entries"]
    baseline_rows = [e for e in entries if e.get("source") == "baseline"]
    assert baseline_rows, "baseline must appear in governance list"
    assert all(e.get("status") == "approved" for e in baseline_rows)
    # learned approved entry wins: CVE-2020-11022 appears exactly once
    ids = [
        cve_entry["id"]
        for row in entries
        for cve_entry in (row.get("cves") or [])
    ]
    assert ids.count("CVE-2020-11022") == 1

    payload = client.get("/payloads:learned")
    assert payload.status_code == 200
    p_entries = payload.json()["entries"]
    p_baseline = [e for e in p_entries if e.get("source") == "baseline"]
    assert p_baseline, "payload baseline must appear in governance list"
    assert all(e.get("status") == "approved" for e in p_baseline)
    assert any(e.get("payload_class") == "sqli" for e in p_baseline)

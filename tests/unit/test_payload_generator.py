from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))


def test_payload_library_loads_from_data_file_and_learns(tmp_path, monkeypatch) -> None:
    import json as _json
    from netsec_control_plane.payload_generator import (
        _learned_entry_id,
        _merge_into_payload_library,
        _read_learned_payloads,
        _write_learned_payloads,
        generate_payloads,
    )

    library_path = tmp_path / "payload-library.json"
    library_path.write_text(
        _json.dumps(
            {"schema_version": "netsec.payload_library/1", "classes": {"xss": [{"name": "reflected", "value": "<script>alert(1)</script>"}]}},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(library_path))
    monkeypatch.setenv("NETSEC_PAYLOAD_LEARNED_PATH", str(tmp_path / "payload-learned.json"))

    baseline = generate_payloads("xss")
    assert baseline and baseline[0]["value"] == "<script>alert(1)</script>"
    assert generate_payloads("sqli") == ()

    # submit candidate -> candidate-only does not join baseline
    entries = _read_learned_payloads()
    entries.append(
        {
            "entry_id": _learned_entry_id("sqli", "' OR 1=1--"),
            "payload_class": "sqli",
            "name": "learned-union",
            "value": "' OR 1=1--",
            "source": "test",
            "status": "candidate",
            "learned_at": "now",
        }
    )
    _write_learned_payloads(entries)
    assert generate_payloads("sqli") == ()

    # approve persists into the baseline data file and joins generation
    _merge_into_payload_library("sqli", [{"name": "learned-union", "value": "' OR 1=1--"}])
    payload = _json.loads(library_path.read_text(encoding="utf-8"))
    assert any(c["value"] == "' OR 1=1--" for c in payload["classes"]["sqli"])
    values = [item["value"] for item in generate_payloads("sqli")]
    assert "' OR 1=1--" in values


def test_payload_candidate_admission_standard_rejects_noise(tmp_path, monkeypatch) -> None:
    import json as _json
    from pydantic import ValidationError
    from netsec_control_plane.payload_generator import (
        PayloadLearnRequest,
        _validate_payload_value,
        generate_payloads,
    )

    monkeypatch.setenv("NETSEC_PAYLOAD_LEARNED_PATH", str(tmp_path / "payload-learned.json"))
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(tmp_path / "payload-library.json"))
    (tmp_path / "payload-library.json").write_text(
        _json.dumps({"schema_version": "netsec.payload_library/1", "classes": {}}), encoding="utf-8"
    )

    assert _validate_payload_value("  ' OR 1=1--  ") == "' OR 1=1--"
    for bad in ("", "   ", "aaaa", "a\x00b", "ab\x01cd"):
        try:
            PayloadLearnRequest(payload_class="sqli", value=bad)
        except ValidationError:
            continue
        raise AssertionError(f"should reject {bad!r}")
    assert generate_payloads("sqli") == ()


def test_worker_extracts_confirmed_payloads_and_control_plane_learns(tmp_path, monkeypatch) -> None:
    import json as _json
    from netsec_legacy_v2_runtime.agent_worker_runner import _structured_refs_from_response
    from netsec_control_plane.payload_generator import _read_learned_payloads, auto_learn_payload_candidates

    monkeypatch.setenv("NETSEC_PAYLOAD_LEARNED_PATH", str(tmp_path / "payload-learned.json"))
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(tmp_path / "payload-library.json"))
    (tmp_path / "payload-library.json").write_text(
        _json.dumps({"schema_version": "netsec.payload_library/1", "classes": {}}), encoding="utf-8"
    )

    parsed = {
        "web_access_validations": [
            {"url": "http://t/?id=1", "method": "GET", "verdict": "confirmed", "payload": "' OR 1=1--", "payload_class": "sqli"},
            {"url": "http://t/?q=a", "method": "GET", "verdict": "refuted", "payload": "<script>x</script>", "payload_class": "xss"},
            {"url": "http://t/", "method": "GET", "verdict": "confirmed"},
        ]
    }
    refs = _structured_refs_from_response(parsed, envelope={"node_phase": "web_access_validation"}, task={})
    learned = refs.get("learned_payloads") or ()
    assert len(learned) == 1
    assert learned[0]["value"] == "' OR 1=1--"
    assert learned[0]["payload_class"] == "sqli"

    added = auto_learn_payload_candidates(list(learned))
    assert added == 1
    entries = _read_learned_payloads()
    assert any(e["payload_class"] == "sqli" and e["value"] == "' OR 1=1--" and e["status"] == "candidate" for e in entries)
    # duplicate is skipped
    assert auto_learn_payload_candidates(list(learned)) == 0


def test_payload_baseline_is_external_only_and_missing_file_fails_fast(tmp_path, monkeypatch) -> None:
    import netsec_control_plane.payload_generator as pg
    import pytest

    assert not hasattr(pg, "_LIBRARY"), "embedded payload baseline must not exist in code"
    missing = tmp_path / "missing-payload-library.json"
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(missing))
    with pytest.raises(FileNotFoundError):
        pg.generate_payloads("sqli")


def test_payload_library_cache_is_path_keyed(tmp_path, monkeypatch) -> None:
    import json as _json
    from netsec_control_plane.payload_generator import generate_payloads

    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text(_json.dumps({"schema_version": "netsec.payload_library/1", "classes": {"sqli": [{"name": "a", "value": "A"}]}}), encoding="utf-8")
    b.write_text(_json.dumps({"schema_version": "netsec.payload_library/1", "classes": {"sqli": [{"name": "b", "value": "B"}]}}), encoding="utf-8")
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(a))
    assert generate_payloads("sqli")[0]["value"] == "A"
    # A same-path atomic replacement must invalidate by file identity, not by a
    # one-second timestamp window that can serve stale payloads under a busy
    # test or control-plane process.
    a.write_text(_json.dumps({"schema_version": "netsec.payload_library/1", "classes": {"sqli": [{"name": "b", "value": "B"}]}}), encoding="utf-8")
    assert generate_payloads("sqli")[0]["value"] == "B"
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(b))
    assert generate_payloads("sqli")[0]["value"] == "B"


def test_new_payload_class_can_be_generated_after_approval_without_code_change(tmp_path, monkeypatch) -> None:
    import json as _json
    from netsec_control_plane.payload_generator import (
        PayloadRequest,
        _merge_into_payload_library,
        generate_payloads,
    )

    library_path = tmp_path / "payload-library.json"
    library_path.write_text(
        _json.dumps({"schema_version": "netsec.payload_library/1", "classes": {}}), encoding="utf-8"
    )
    monkeypatch.setenv("NETSEC_PAYLOAD_LIBRARY_PATH", str(library_path))
    monkeypatch.setenv("NETSEC_PAYLOAD_LEARNED_PATH", str(tmp_path / "payload-learned.json"))

    # A class outside the original Literal is accepted by the API model
    request = PayloadRequest(payload_class="WebSocket Hijack", limit=5)
    assert request.payload_class == "websocket_hijack"

    # after admin approval merges it into the baseline it becomes generatable
    _merge_into_payload_library("websocket_hijack", [{"name": "upgrade", "value": "Connection: Upgrade"}])
    values = [item["value"] for item in generate_payloads("websocket_hijack")]
    assert "Connection: Upgrade" in values

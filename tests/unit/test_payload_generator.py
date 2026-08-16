from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))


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

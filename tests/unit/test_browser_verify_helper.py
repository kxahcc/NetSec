from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_web_intel_agent.browser_verify import (  # noqa: E402
    _cookie_jar_payload,
    _load_cookie_jar,
    _write_cookie_jar,
)


def test_cookie_jar_roundtrip_keeps_full_cookies(tmp_path: Path) -> None:
    cookies = [
        {"name": "session", "value": "abc", "domain": "portal.example.test", "path": "/"},
        {"name": "csrf", "value": "xyz", "domain": "portal.example.test", "path": "/"},
    ]
    path = str(tmp_path / "jar.json")
    written = _write_cookie_jar(path, cookies)
    assert written == path
    loaded = _load_cookie_jar(path, "https://portal.example.test/login")
    assert loaded == cookies


def test_load_cookie_jar_accepts_legacy_flat_map(tmp_path: Path) -> None:
    path = tmp_path / "legacy.json"
    path.write_text('{"session": "legacy-abc"}', encoding="utf-8")
    loaded = _load_cookie_jar(str(path), "https://portal.example.test/")
    assert loaded == [
        {"name": "session", "value": "legacy-abc", "domain": "portal.example.test", "path": "/"}
    ]


def test_load_cookie_jar_missing_or_invalid_returns_empty(tmp_path: Path) -> None:
    assert _load_cookie_jar(str(tmp_path / "missing.json"), "https://portal.example.test/") == []
    invalid = tmp_path / "invalid.json"
    invalid.write_text("not json", encoding="utf-8")
    assert _load_cookie_jar(str(invalid), "https://portal.example.test/") == []


def test_cookie_jar_payload_contains_map_and_full_cookies() -> None:
    payload = _cookie_jar_payload(
        [{"name": "a", "value": "1", "domain": "x.test", "path": "/"}]
    )
    assert payload["map"] == {"a": "1"}
    assert payload["cookies"] == [{"name": "a", "value": "1", "domain": "x.test", "path": "/"}]

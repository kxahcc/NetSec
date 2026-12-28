from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_kali_control_plane_watchdog_uses_authenticated_health_with_debounce() -> None:
    script = (
        ROOT / "deploy" / "scripts" / "kali" / "watch-control-plane.sh"
    ).read_text(encoding="utf-8")

    assert "http://127.0.0.1:8000/health" in script
    assert "'\"status\":\"ok\"'" in script
    assert "FAILURE_THRESHOLD" in script
    assert "failures=$((failures + 1))" in script
    assert 'deploy/scripts/kali/start-control-plane.sh' in script
    assert "curl -fsS -m 5 http://127.0.0.1:8000/ >/dev/null" not in script
    assert "msfrpcd" not in script
    assert "netsec-pass" not in script

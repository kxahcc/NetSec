from __future__ import annotations

from pathlib import Path


def test_app_py_has_no_unqualified_uuid_module_usage() -> None:
    source = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "api"
        / "netsec_control_plane"
        / "app.py"
    ).read_text(encoding="utf-8")
    assert "uuid.uuid4" not in source

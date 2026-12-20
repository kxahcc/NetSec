"""Structural guard: no wildcard imports in the control-plane package.

The route modules used `from .app_helpers import *`, which made every helper
implicitly available, hid real import drift and made monkeypatch targets
ambiguous.  Every module now imports the names it uses explicitly, and this
test keeps it that way.
"""
from __future__ import annotations

from pathlib import Path

CONTROL_PLANE = Path(__file__).resolve().parents[2] / "services" / "control_plane" / "netsec_control_plane"


def test_no_wildcard_imports_in_control_plane() -> None:
    offenders: list[str] = []
    for path in sorted(CONTROL_PLANE.glob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("from ") and " import *" in stripped:
                offenders.append(f"{path.name}:{number}: {stripped}")
    assert not offenders, "wildcard imports reintroduced:\n" + "\n".join(offenders)

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import app_helpers  # noqa: E402


def test_retired_platform_probe_cannot_write_channel_evidence() -> None:
    assert not hasattr(app_helpers, "_declare_probe_outcome_on_channel")
    assert not hasattr(app_helpers, "_probe_declaration_for_outcome")

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_agent_framework.intake_router import (  # noqa: E402
    _extract_target_hints,
    _normalize_url,
)


def test_intake_router_rejects_unexpanded_shell_url_port_templates() -> None:
    message = "scan http://127.0.0.1:9100$u/ with a cookie-free loop"

    hints = _extract_target_hints(message)
    assert all(hint.target_type != "url" for hint in hints)
    assert _normalize_url("http://127.0.0.1:9100$u/") == ""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_v2_contracts import RiskMode  # noqa: E402
from netsec_control_plane.operator_intake import (  # noqa: E402
    OperatorIntakeRequest,
    _risk_mode_for_request,
)


def test_intake_without_an_explicit_mode_defaults_to_open_mode() -> None:
    request = OperatorIntakeRequest(
        message="Exploit DVWA and get a shell, including RCE and impact validation."
    )

    assert _risk_mode_for_request(request, ()) is RiskMode.OPEN_MODE


def test_intake_respects_an_explicit_risk_mode() -> None:
    request = OperatorIntakeRequest(
        message="Exploit the authorized lab target.",
        risk_mode=RiskMode.MANUAL_REVIEW,
    )

    assert _risk_mode_for_request(request, ()) is RiskMode.MANUAL_REVIEW

"""Asset identity hygiene: no IP ever becomes a domain asset.

Recorded on the ASM acceptance runs: a single URL scope produced four asset
nodes, one of which was ``subdomain 192.168.78.1`` -- an IP literal typed as a
subdomain.  Root cause: ``is_subdomain`` applied public-suffix logic to the IP,
yielding the bogus registrable domain ``78.1``.  The rest of the pipeline had a
workaround (``stage2_readiness._is_ip_valued_subdomain``), which is exactly the
"patch downstream instead of fixing the source" pattern that keeps producing
data-quality noise in the asset graph.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from netsec_control_plane.operator_intake import (  # noqa: E402
    OperatorIntakeRequest,
    build_operator_intake_plan,
)
from netsec_web_intel_agent.domains import is_subdomain  # noqa: E402


def test_ip_literals_are_never_subdomains() -> None:
    for value in ("192.168.78.1", "10.0.0.5", "192.168.78.1/32", "::1"):
        assert is_subdomain(value) is False, value
    # Real hostnames keep working.
    assert is_subdomain("a.example.test") is True
    assert is_subdomain("example.test") is False


def test_intake_never_registers_an_ip_as_a_subdomain() -> None:
    plan = build_operator_intake_plan(
        OperatorIntakeRequest(
            message="assess http://192.168.78.1:9100/login.php",
            explicit_targets=("http://192.168.78.1:9100/login.php",),
            response_language="en-US",
        )
    )
    typed = [(item.asset_type, item.value) for item in plan.initial_discoveries]
    assert not [item for item in typed if str(item[0]).endswith("subdomain")], typed
    assert all("192.168.78.1" != value for asset_type, value in typed if "domain" in str(asset_type)), typed

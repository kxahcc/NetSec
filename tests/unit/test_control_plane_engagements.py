from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, create_scope_policy_snapshot  # noqa: E402
from netsec_v2_contracts import LayeredQuotas, RiskMode  # noqa: E402


def test_create_scope_policy_snapshot_normalizes_roots_and_quotas() -> None:
    snapshot = create_scope_policy_snapshot(
        EngagementCreateRequest(
            engagement_id="eng-1",
            root_domains=("Example.Test.",),
            cidrs=("192.0.2.9/24",),
            asns=("64512",),
            denied_patterns=("*.vendor.test", "*.vendor.test"),
            risk_mode=RiskMode.STANDARD_VERIFY,
            quotas=LayeredQuotas(http_probe=10, port_scan=2),
        )
    )

    assert snapshot.engagement_id == "eng-1"
    assert snapshot.allowed_roots == ("192.0.2.0/24", "AS64512", "example.test")
    assert snapshot.denied_patterns == ("*.vendor.test",)
    assert snapshot.risk_mode is RiskMode.STANDARD_VERIFY
    assert snapshot.quotas.http_probe == 10
    assert snapshot.quotas.port_scan == 2


def test_engagement_requires_at_least_one_authorized_root() -> None:
    with pytest.raises(ValueError):
        create_scope_policy_snapshot(EngagementCreateRequest(engagement_id="eng-1"))

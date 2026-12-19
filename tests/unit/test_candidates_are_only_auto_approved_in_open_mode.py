"""Auto-approving candidates is an open-mode behaviour, not a default.

Approving candidates is one of the eight human gates (``approve_assets``), and that gate
only fires while no asset is approved -- so a platform that approves them first makes the
gate unreachable.  The quota flag defaulted to true and had no link to the risk mode:
measured 2026-09-21, an engagement in *manual review* auto-approved its own candidates and
the operator was never asked.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402
from netsec_control_plane.gate_policy import may_auto_approve_candidates  # noqa: E402
from netsec_v2_contracts import LayeredQuotas, RiskMode  # noqa: E402


class _Subject:
    def __init__(self, mode: RiskMode, *, flag: bool = True) -> None:
        self.risk_mode = mode
        self.quotas = LayeredQuotas(auto_approve_candidates=flag)


def test_only_open_mode_may_auto_approve() -> None:
    assert may_auto_approve_candidates(_Subject(RiskMode.OPEN_MODE)) is True
    assert may_auto_approve_candidates(_Subject(RiskMode.MANUAL_REVIEW)) is False
    assert may_auto_approve_candidates(_Subject(RiskMode.SAFE_MODE)) is False
    # The operator's own switch still decides inside open mode.
    assert may_auto_approve_candidates(_Subject(RiskMode.OPEN_MODE, flag=False)) is False
    # A subject nobody described is not a licence to approve.
    assert may_auto_approve_candidates(object()) is False


@pytest.mark.parametrize(
    ("mode", "expected_status"),
    [("open_mode", "approved"), ("manual_review", "candidate")],
)
def test_the_intake_path_follows_the_mode(mode: str, expected_status: str) -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = f"eng-auto-{mode}"
    client.post(
        "/engagements",
        json={
            "engagement_id": engagement_id,
            "root_domains": ["example.test"],
            "risk_mode": mode,
        },
    )

    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "intake",
                    "source_type": "operator",
                }
            ]
        },
    )
    assert ingested.status_code == 200, ingested.text
    asset_id = ingested.json()["assets"][0]["asset_id"]

    from netsec_control_plane.agent_framework_bridge import _auto_resolve_candidate_assets

    _auto_resolve_candidate_assets(store, engagement_id, actor="agent_framework")

    asset = store.get_asset(engagement_id, asset_id)
    assert asset.status.value == expected_status, asset
    assert asset.approval_basis == ("platform_auto" if expected_status == "approved" else "")

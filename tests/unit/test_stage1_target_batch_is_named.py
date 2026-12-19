"""A capped Stage-1 Web batch names the approved targets it left out.

Measured 2026-09-20: ``_prioritized_web_target_ids`` handed the Stage-1 Web worker at most
twenty-four approved targets, chosen by the platform's risk-flag ordering, and said nothing
about the rest.  A target that is never offered cannot be mapped, and no reading carried the
count -- so "the batch was capped" and "these are the approved Web targets" read the same to
the model and to the operator.  The cap itself stays (payload cost); what is added is the
remainder, named to the model, so it can ask for what the batch does not carry instead of
concluding that coverage is complete.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.agent_framework_bridge import (  # noqa: E402
    _prioritized_web_target_ids,
    _stage1_target_batch_note,
    _web_target_batch,
)
from netsec_v2_contracts import AssetType  # noqa: E402
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402


def _store_with_targets(count: int, *, flagged: tuple[int, ...] = (1, 2, 3, 4)):
    store = InMemoryControlPlaneStore()
    engagement_id = "eng-stage1-batch-1"
    store.create_engagement(
        EngagementCreateRequest(engagement_id=engagement_id, root_domains=("example.test",))
    )
    ingestion = store.ingest_discovered_assets(
        engagement_id,
        tuple(
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value=f"host-{index:02d}.example.test",
                source_id="batch",
                source_type="fixture",
                risk_flags=("waf",) if index in flagged else (),
            )
            for index in range(count)
        ),
        actor="test",
    )
    return store, engagement_id, tuple(asset.asset_id for asset in ingestion.assets)


def test_a_capped_batch_returns_its_remainder() -> None:
    store, engagement_id, asset_ids = _store_with_targets(30)
    offered, omitted = _web_target_batch(asset_ids, store, engagement_id, cap=8)

    assert len(offered) == 8
    assert len(omitted) == 22
    assert set(offered) | set(omitted) == set(asset_ids)
    assert not (set(offered) & set(omitted))
    # The platform's risk-flag hint still decides the order of the batch.
    flagged = {
        asset_id
        for asset_id in asset_ids
        if "waf" in (store.get_asset(engagement_id, asset_id).risk_flags or ())
    }
    assert flagged <= set(offered)


def test_a_batch_that_is_the_whole_set_has_no_remainder() -> None:
    store, engagement_id, asset_ids = _store_with_targets(3)
    offered, omitted = _web_target_batch(asset_ids, store, engagement_id, cap=8)

    assert offered == asset_ids
    assert omitted == ()


def test_the_note_names_what_the_batch_left_out() -> None:
    store, engagement_id, asset_ids = _store_with_targets(30)
    offered, omitted = _web_target_batch(asset_ids, store, engagement_id, cap=8)

    note = _stage1_target_batch_note(offered=offered, omitted=omitted, approved=asset_ids)

    assert "8 of 30" in note
    assert omitted[0] in note
    assert "not in front of you" in note
    assert "coverage is complete" in note, "the model is told what NOT to conclude"


def test_a_full_batch_gets_no_note() -> None:
    """Non-vacuity: a disclaimer on every batch would train the reader to ignore it."""

    store, engagement_id, asset_ids = _store_with_targets(3)
    offered, omitted = _web_target_batch(asset_ids, store, engagement_id, cap=8)
    assert _stage1_target_batch_note(offered=offered, omitted=omitted, approved=asset_ids) == ""
    # And the old entry point alone cannot tell a caller what was left out: it returns the batch,
    # ordered by the platform's risk hint, with no remainder anywhere.
    legacy = _prioritized_web_target_ids(asset_ids, store, engagement_id, cap=2)
    assert len(legacy) == 2
    assert legacy == _web_target_batch(asset_ids, store, engagement_id, cap=2)[0]

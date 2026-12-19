from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.canary_validation import (  # noqa: E402
    CanaryCreateRequest,
    CanaryObserveRequest,
    CanaryRecord,
    CanaryStore,
    canary_summary_payload,
)


def test_canary_create_list_and_unique_values(tmp_path: Path) -> None:
    store = CanaryStore(tmp_path / "canaries.json")
    first = store.create(
        "eng-1",
        CanaryCreateRequest(
            kind="parameter",
            target="https://app.example.test/item?id=1",
            channel_id="https://app.example.test/item",
            purpose="validate SQL injection in id",
            expected_locations=("response", "storage"),
        ),
    )
    second = store.create(
        "eng-1",
        CanaryCreateRequest(
            kind="oob",
            target="https://app.example.test/export",
            purpose="blind SSRF callback",
            expected_locations=("oob",),
        ),
    )
    assert first.canary_id != second.canary_id
    assert first.value != second.value
    assert first.status == "active"
    assert first.value.startswith("nc-")
    assert first.expires_at is not None and first.expires_at > datetime.now(timezone.utc)

    listed = store.list("eng-1")
    assert len(listed) == 2
    assert store.list("eng-2") == ()


def test_canary_dual_channel_confirmation(tmp_path: Path) -> None:
    store = CanaryStore(tmp_path / "canaries.json")
    record = store.create(
        "eng-1",
        CanaryCreateRequest(
            kind="parameter",
            target="https://app.example.test/item?id=1",
            purpose="validate SQL injection",
        ),
    )
    value = record.value

    primary, matches = store.observe(
        "eng-1",
        CanaryObserveRequest(
            text=f"SELECT * FROM items WHERE id={value}",
            location="response",
            evidence_ref_id="ev:1",
            reason="response echo",
        ),
    )
    assert primary is not None and primary.status == "seen"
    assert primary.seen_channels == ("response",)
    assert len(matches) == 1

    # A second independent channel (stored data / error page) confirms.
    primary, matches = store.observe(
        "eng-1",
        CanaryObserveRequest(
            canary_id=record.canary_id,
            location="storage",
            evidence_ref_id="ev:2",
            reason="value found in exported database row",
        ),
    )
    assert primary is not None and primary.status == "confirmed"
    assert primary.seen_channels == ("response", "storage")
    assert primary.first_seen_location == "response"
    assert primary.first_seen_evidence_ref_id == "ev:1"


def test_canary_oob_single_channel_confirms(tmp_path: Path) -> None:
    store = CanaryStore(tmp_path / "canaries.json")
    record = store.create(
        "eng-1",
        CanaryCreateRequest(
            kind="oob",
            target="https://app.example.test/export",
            purpose="blind SSRF callback",
            expected_locations=("oob",),
        ),
    )
    primary, matches = store.observe(
        "eng-1",
        CanaryObserveRequest(
            canary_id=record.canary_id,
            location="oob",
            evidence_ref_id="ev:oob",
            reason="interaction callback received",
        ),
    )
    assert primary is not None and primary.status == "confirmed"
    assert primary.seen_channels == ("oob",)


def test_canary_text_scan_and_expiry(tmp_path: Path) -> None:
    store = CanaryStore(tmp_path / "canaries.json")
    record = store.create(
        "eng-1",
        CanaryCreateRequest(
            kind="parameter",
            target="https://app.example.test/",
            purpose="XXE file read",
            expected_locations=("response",),
        ),
    )
    value = record.value
    primary, matches = store.observe(
        "eng-1",
        CanaryObserveRequest(
            text=f"file content: {value}",
            location="response",
        ),
    )
    assert primary is not None and primary.status == "seen"

    expired = store.expire("eng-1", record.canary_id, actor_id="operator")
    assert expired is not None and expired.status == "expired"
    assert store.list("eng-1") == ()
    assert len(store.list("eng-1", include_expired=True)) == 1

    # An expired canary can no longer be observed.
    primary, matches = store.observe(
        "eng-1",
        CanaryObserveRequest(
            canary_id=record.canary_id,
            location="response",
        ),
    )
    assert primary is None
    assert matches == ()


def test_canary_summary_payload_is_compact(tmp_path: Path) -> None:
    store = CanaryStore(tmp_path / "canaries.json")
    store.create(
        "eng-1",
        CanaryCreateRequest(
            kind="parameter",
            target="https://app.example.test/",
            purpose="SQL injection",
        ),
    )
    summary = canary_summary_payload(store.list("eng-1"))
    assert summary["active_count"] == 1
    assert summary["confirmed_count"] == 0
    assert summary["canaries"][0]["status"] == "active"
    assert "value" not in summary["canaries"][0]


def test_canary_record_observe_is_immutable_and_idempotent() -> None:
    record = CanaryRecord(
        canary_id="canary-test",
        engagement_id="eng-1",
        value="nc-test",
    )
    seen = record.observe(location="response", evidence_ref_id="ev:1")
    assert seen is not record
    assert record.status == "active"
    seen_again = seen.observe(location="response", evidence_ref_id="ev:2")
    assert seen_again.seen_channels == ("response",)
    assert seen_again.first_seen_evidence_ref_id == "ev:1"

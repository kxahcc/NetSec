from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.test_identities import (  # noqa: E402
    TestIdentityCreateRequest,
    TestIdentityStore,
    TestIdentityUpdateRequest,
)


def test_test_identity_store_roundtrip_and_redaction(tmp_path: Path) -> None:
    store = TestIdentityStore(tmp_path / "test-identities.json")
    created = store.create(
        "eng-1",
        TestIdentityCreateRequest(
            label="student-A",
            kind="login",
            target="https://portal.example.test",
            username="stu_a",
            secret="Sup3rSecret!",
            actor_id="operator",
        ),
    )
    assert created.secret == "Sup3rSecret!"

    listed = store.list("eng-1")
    assert len(listed) == 1
    redacted = listed[0].redacted()
    assert redacted["secret"] == "••••••••"
    assert redacted["has_secret"] is True

    full = store.get("eng-1", created.identity_id)
    assert full is not None and full.secret == "Sup3rSecret!"

    revoked = store.revoke("eng-1", created.identity_id, actor_id="operator")
    assert revoked is not None and revoked.status == "revoked"
    assert store.list("eng-1") == ()


def test_test_identity_update_keeps_secret_when_not_provided(tmp_path: Path) -> None:
    store = TestIdentityStore(tmp_path / "test-identities.json")
    created = store.create(
        "eng-1",
        TestIdentityCreateRequest(label="api-key", kind="api_key", secret="k-123456"),
    )
    updated = store.update(
        "eng-1",
        created.identity_id,
        TestIdentityUpdateRequest(label="api-key-v2", actor_id="operator"),
    )
    assert updated is not None
    assert updated.label == "api-key-v2"
    assert updated.secret == "k-123456"

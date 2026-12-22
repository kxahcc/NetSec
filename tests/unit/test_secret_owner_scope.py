"""Credential ownership uses one rule for model, MCP and tool keys.

Authentication is currently off, so every request is the default admin and
resolves to the global scope (``owner=""``).  The same code path must serve a
named scope, so enabling authentication later changes no structure and needs no
migration - and the default scope keeps its original file path.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.secret_store import SecretStore, normalize_owner  # noqa: E402
import netsec_control_plane.secret_store as secret_store_module  # noqa: E402


def test_default_scope_keeps_its_path_and_named_scopes_are_isolated(tmp_path: Path) -> None:
    store = SecretStore(tmp_path)
    assert store.owner_path() == tmp_path / "encrypted.json"
    assert store.owner_path("") == store.owner_path(None)

    store.set_secret("SHODAN_API_KEY", "global-value")
    store.set_secret("SHODAN_API_KEY", "alice-value", owner="alice")

    assert store.get_secret("SHODAN_API_KEY") == "global-value"
    assert store.get_secret("SHODAN_API_KEY", owner="alice") == "alice-value"
    assert store.list_names() == ("SHODAN_API_KEY",)
    assert store.list_names(owner="alice") == ("SHODAN_API_KEY",)
    assert store.list_owners() == ("alice",)
    assert (tmp_path / "encrypted.json").exists()
    assert (tmp_path / "owners" / "encrypted.alice.json").exists()

    assert store.delete("SHODAN_API_KEY", owner="alice") is True
    assert store.list_names(owner="alice") == ()
    assert store.get_secret("SHODAN_API_KEY") == "global-value", "one scope must not delete another"


def test_rotation_covers_every_scope(tmp_path: Path) -> None:
    store = SecretStore(tmp_path)
    store.set_secret("GITHUB_TOKEN", "global-token")
    store.set_secret("GITHUB_TOKEN", "alice-token", owner="alice")

    result = store.rotate()

    assert result is not None
    assert store.get_secret("GITHUB_TOKEN") == "global-token"
    assert store.get_secret("GITHUB_TOKEN", owner="alice") == "alice-token"


def test_rapid_rotations_keep_distinct_archived_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 1, 0, 0, 0, tzinfo=tz or timezone.utc)

    monkeypatch.setattr(secret_store_module, "datetime", FixedDateTime)
    store = SecretStore(tmp_path)
    store.set_secret("TOKEN", "value")

    first = store.rotate()
    second = store.rotate()

    archives = sorted((tmp_path / "keys").glob("*.key"))
    assert first["archived_keys"] == 1
    assert second["archived_keys"] == 2
    assert len(archives) == 2
    assert len({path.name for path in archives}) == 2
    assert store.get_secret("TOKEN") == "value"


def test_owner_names_are_normalized() -> None:
    assert normalize_owner(None) == ""
    assert normalize_owner("  ") == ""
    assert normalize_owner(" alice ") == "alice"


def test_unsafe_owner_names_are_collision_free_and_rotatable(tmp_path: Path) -> None:
    store = SecretStore(tmp_path)
    slash_path = store.owner_path("a/b")
    underscore_path = store.owner_path("a_b")

    assert slash_path != underscore_path
    assert underscore_path == tmp_path / "owners" / "encrypted.a_b.json"
    assert slash_path.name.startswith("encrypted.~")

    store.set_secret("TOKEN", "slash-value", owner="a/b")
    store.set_secret("TOKEN", "underscore-value", owner="a_b")
    store.set_secret("TOKEN", "tilde-one", owner="~owner")
    store.set_secret("TOKEN", "tilde-two", owner="?owner")

    assert store.get_secret("TOKEN", owner="a/b") == "slash-value"
    assert store.get_secret("TOKEN", owner="a_b") == "underscore-value"
    assert store.get_secret("TOKEN", owner="~owner") == "tilde-one"
    assert store.get_secret("TOKEN", owner="?owner") == "tilde-two"
    assert set(store.list_owners()) == {"a/b", "a_b", "~owner", "?owner"}
    assert "slash-value" not in slash_path.read_text(encoding="utf-8")

    result = store.rotate()
    assert result["scopes"] == 5
    assert store.get_secret("TOKEN", owner="a/b") == "slash-value"
    assert store.get_secret("TOKEN", owner="a_b") == "underscore-value"
    assert store.get_secret("TOKEN", owner="~owner") == "tilde-one"
    assert store.get_secret("TOKEN", owner="?owner") == "tilde-two"


def test_secret_document_owner_mismatch_and_corruption_fail_closed(tmp_path: Path) -> None:
    store = SecretStore(tmp_path)
    store.set_secret("TOKEN", "alice-value", owner="alice")
    path = store.owner_path("alice")
    document = json.loads(path.read_text(encoding="utf-8"))
    document["owner"] = "bob"
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ValueError, match="owner|unreadable|invalid"):
        store.get_secret("TOKEN", owner="alice")

    path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="unreadable"):
        store.get_secret("TOKEN", owner="alice")

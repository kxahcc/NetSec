from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_v2_contracts import ContractViolation  # noqa: E402
from netsec_control_plane.sql_store import SqlControlPlaneStore  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402


def test_get_host_run_uses_list_view_when_single_row_read_is_stale(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = SqlControlPlaneStore(f"sqlite:///{tmp_path / 'netsec.sqlite3'}")
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-host-read-1",
            root_domains=("example.test",),
        )
    )
    record = SimpleNamespace(run_id="host-read-1")

    def stale_single_row_read(*args: object, **kwargs: object) -> object:
        raise ContractViolation("unknown host run host-read-1")

    monkeypatch.setattr(store, "_get_host_run", stale_single_row_read)
    monkeypatch.setattr(
        store,
        "list_host_runs",
        lambda engagement_id: (record,) if engagement_id == "eng-host-read-1" else (),
    )

    assert store.get_host_run("eng-host-read-1", "host-read-1") is record

from __future__ import annotations

import sys
import threading
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "agent"))

from netsec_control_plane.app_helpers import _engagement_claim_lock  # noqa: E402


def test_engagement_claim_lock_is_stable_and_serializes_threads() -> None:
    first = _engagement_claim_lock("eng-claim-lock-test")
    second = _engagement_claim_lock("eng-claim-lock-test")
    entered = threading.Event()
    release = threading.Event()
    order: list[str] = []

    def contender() -> None:
        with second:
            order.append("second-enter")
            release.set()

    with first:
        thread = threading.Thread(target=contender)
        thread.start()
        entered.wait(timeout=0.1)
        order.append("first-release")
    release.wait(timeout=1.0)
    thread.join(timeout=1.0)

    assert first is second
    assert order == ["first-release", "second-enter"]
    assert entered.is_set() is False


def test_postgres_store_uses_advisory_lock_instead_of_process_only_mutex() -> None:
    statements: list[str] = []

    class _Connection:
        def execute(self, statement: object, _parameters: dict[str, object]) -> None:
            statements.append(str(statement))

        def close(self) -> None:
            statements.append("close")

    class _Engine:
        dialect = SimpleNamespace(name="postgresql")

        def connect(self) -> _Connection:
            statements.append("connect")
            return _Connection()

    with _engagement_claim_lock(
        "eng-postgres-advisory-lock",
        store=SimpleNamespace(engine=_Engine()),
    ):
        pass

    assert statements[0] == "connect"
    assert any("pg_advisory_lock" in statement for statement in statements)
    assert any("pg_advisory_unlock" in statement for statement in statements)
    assert statements[-1] == "close"

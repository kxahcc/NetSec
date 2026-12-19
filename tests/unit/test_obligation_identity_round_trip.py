"""One identity for a channel: the obligation, and it reads back.

The ledger counts obligations, the registry binds verdicts to channels, and the
report cites the unit.  When those three named the same work differently, a verdict
could close nothing (r14: 11 channels, 0 judged) and two runs on one target could
not be compared.  ``key_from_obligation_id`` is what lets a verdict that already
carries the identity be *taken as given* instead of re-derived into a second name;
``channel_key`` is what derives that identity from the channel's facts.

The unit id is the only part allowed to contain the ``:`` separator, because it can
be a URL or ``host:port``.  It travels outside the fixed tail, so the boundary stays
unambiguous -- both cases are pinned below.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.obligations import (  # noqa: E402
    ObligationKey,
    channel_key,
    key_from_obligation_id,
    obligation_id,
)


def test_a_url_unit_id_reads_back_unchanged() -> None:
    key = ObligationKey.build(
        domain="web",
        unit_kind="endpoint",
        claim_class="sql_injection",
        endpoint="http://192.168.78.1:9100/vulnerabilities/sqli/",
    )
    restored = key_from_obligation_id(obligation_id(key))
    assert restored == key


def test_an_input_unit_reads_back_unchanged() -> None:
    key = ObligationKey.build(
        domain="web",
        unit_kind="input",
        claim_class="sql_injection",
        endpoint="http://host/vulnerabilities/sqli/",
        method="get",
        location="query",
        name="id",
    )
    restored = key_from_obligation_id(obligation_id(key))
    assert restored == key
    assert restored is not None and restored.name == "id"


def test_the_identity_has_no_colon_in_its_fixed_tail() -> None:
    """A component carrying ``:`` would move the parse boundary."""

    key = channel_key(
        url="http://host:9100/x",
        method="GET",
        param="a:b",
        category="sql_injection",
    )
    identity = obligation_id(key)
    restored = key_from_obligation_id(identity)
    assert restored is not None
    assert ":" not in restored.name
    assert restored.unit_id == key.unit_id


def test_two_parameters_on_one_url_are_two_units() -> None:
    first = channel_key(url="http://host/x?id=1", method="GET", param="id", category="sql_injection")
    second = channel_key(url="http://host/x?id=1", method="GET", param="Submit", category="sql_injection")
    assert obligation_id(first) != obligation_id(second)


def test_a_parameterless_channel_is_the_endpoint() -> None:
    key = channel_key(url="http://host/x", method="GET", category="sql_injection")
    assert key.unit_kind == "endpoint"
    assert key.unit_id == "http://host/x"


def test_a_foreign_id_is_not_an_obligation() -> None:
    for value in ("work_order:wo-1", "candidate:web.sqli.1", "", "obligation:web:endpoint"):
        assert key_from_obligation_id(value) is None

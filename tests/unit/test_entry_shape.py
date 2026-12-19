"""A named unit owes a minimal profile, not the whole mapping ladder (C44).

The old shape was "mapping first, always": a single interface input still walked the full
enumeration ladder, and a run that skipped it was treated as incomplete.  What the design
asks for is depth that follows the input: a root domain or organisation range gets the full
job; one URL, interface or `ip:port` gets a minimal profile (fingerprint, technology, auth
wall, open ports) and goes straight to disposal -- and if the profile is not there yet, the
reading names which fact is missing instead of calling the run incomplete.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.entry_shape import (  # noqa: E402
    DEPTH_FULL,
    DEPTH_MINIMAL,
    classify_entry_shape,
    mapping_depth_for,
    summarize_entry_shape,
)


def test_a_root_domain_gets_the_full_job() -> None:
    assert classify_entry_shape(("example.test",)) == "root_domain"
    assert mapping_depth_for("root_domain") == DEPTH_FULL
    readout = summarize_entry_shape(("example.test",))
    assert readout["disposal_allowed"] is True
    assert readout["minimal_profile_missing"] == []


def test_a_named_unit_gets_a_minimal_profile_then_disposal() -> None:
    assert classify_entry_shape(("http://target/item?id=1",)) == "url"
    assert classify_entry_shape(("192.168.78.1:9100",)) == "ip_port"
    assert mapping_depth_for("url") == DEPTH_MINIMAL

    incomplete = summarize_entry_shape(("http://target/item",))
    # The minimal profile has to show these facts; until then the run may not dispose --
    # and the reading names exactly what is missing.
    assert incomplete["disposal_allowed"] is False
    assert set(incomplete["minimal_profile_missing"]) == {
        "fingerprint",
        "technology",
        "auth_wall",
        "open_ports",
    }

    complete = summarize_entry_shape(
        ("http://target/item",),
        profile={
            "fingerprint": "PHP/8.1",
            "technology": ["apache", "php"],
            "auth_wall": "login form at /login.php",
            "open_ports": [80, 9100],
        },
    )
    assert complete["disposal_allowed"] is True
    assert complete["minimal_profile_missing"] == []


def test_a_mixed_scope_is_not_treated_as_a_single_unit() -> None:
    assert classify_entry_shape(("example.test", "192.168.78.1:9100")) == "mixed"
    # Mixed scopes are unknown surfaces: the full job runs, so nothing is skipped silently.
    assert mapping_depth_for("mixed") == DEPTH_FULL
    assert summarize_entry_shape(())["entry_shape"] == "unknown"

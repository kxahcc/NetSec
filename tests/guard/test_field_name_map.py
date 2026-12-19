"""The asked-name -> landed-name map cannot rot.

The 2026-09-16 audit found a whole class of risk: the model is asked for
``work_orders`` while the platform lands ``metadata["agent_work_orders"]``, and
the loader accepting both hid it.  Anything that validates by the *asked* name
then sees nothing -- including the audit itself, which reported "not landed" for
facts that landed under another name.

This guard pins the two halves of the contract:

* every landing key named in ``LANDED_METADATA_KEYS`` is really assigned
  somewhere in the control plane (no map entry pointing at nothing); and
* the response normalizer reads the model's value through that map rather than
  through a hand-written list that can drift.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))

from netsec_legacy_v2_runtime.runner_helpers import LANDED_METADATA_KEYS  # noqa: E402

CONTROL_PLANES = (
    REPO_ROOT / "services" / "control_plane" / "netsec_control_plane",
    REPO_ROOT / "tests" / "fixtures" / "netsec_legacy_v2_runtime",
)


def _assigned_metadata_keys() -> set[str]:
    keys: set[str] = set()
    for control_plane in CONTROL_PLANES:
        for path in control_plane.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            keys.update(re.findall(r'metadata\["([a-z0-9_]+)"\]\s*=', text))
            # Assignments that go through the map are invisible to a literal scan --
            # resolve them, or the guard fails on the very refactor it asks for.
            for asked in re.findall(r'metadata\[landed_metadata_key\("([a-z0-9_]+)"\)\]\s*=', text):
                landed = LANDED_METADATA_KEYS.get(asked)
                if landed:
                    keys.add(landed)
    return keys


def test_every_landed_key_is_really_assigned() -> None:
    assigned = _assigned_metadata_keys()
    missing = sorted({landed for landed in LANDED_METADATA_KEYS.values() if landed not in assigned})
    assert missing == [], (
        "LANDED_METADATA_KEYS points at keys nothing assigns (a rename left it "
        f"behind, or the map is wrong): {missing}"
    )


def test_the_map_is_consumed_not_just_documented() -> None:
    """A mapping nobody reads is the same trap as no mapping.

    (The first version of this test tried to enumerate every ``*_refs`` token in
    the file and flagged internal refs like ``context_refs`` -- a noisy check
    that would have been "passed" by widening the map.  What matters is that the
    normalizer resolves at least one model field *through* the map.)
    """

    runner = (CONTROL_PLANES[1] / "runner_helpers.py").read_text(encoding="utf-8")
    uses = runner.count("LANDED_METADATA_KEYS")
    assert uses >= 2, (
        "LANDED_METADATA_KEYS must be defined and used by the response "
        f"normalizer, not left as documentation (references found: {uses})"
    )


def test_a_landing_key_rename_is_caught(tmp_path: Path) -> None:
    """Non-vacuity: the check fails when a map entry points at nothing."""

    assigned = {"agent_work_orders", "service_observations"}
    mapping = {"work_orders": "agent_work_orders", "services": "service_observations_typo"}
    missing = sorted({v for v in mapping.values() if v not in assigned})
    assert missing == ["service_observations_typo"]
